package container

import (
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"golang.org/x/sys/unix"

	"github.com/perch/perch/internal/event"
)

// userEngines asks the engines that users run themselves (rootless Docker and
// Podman) about the containers of those users. The answer is only that user's
// word; see event.Containment.Owner. A user's engine may also hang or answer
// nonsense on purpose, so it is asked in the background and only a few times:
// it must not hold up events. Until it answers, a container has no name.
type userEngines struct {
	ask func(uid uint32, id string) (name, image string, err error) // nil for the real one

	mu    sync.Mutex
	known map[userContainer]*userAnswer
	busy  map[uint32]bool // users whose engine is being asked
}

type userContainer struct {
	uid uint32
	id  string
}

type userAnswer struct {
	name, image string
	tries       int
	retry       time.Time
}

const (
	// Nothing waits for the answer, and Docker gives none while it still starts
	// the container.
	userTimeout   = 2 * time.Second
	maxUsersAsked = 4   // at the same time
	maxUserText   = 256 // bytes of a name or image
)

// describe returns c with its name and image, if its owner's engine has told.
func (u *userEngines) describe(c event.Containment) *event.Containment {
	if c.Owner == 0 || !hexID.MatchString(c.ID) {
		return &c
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	key := userContainer{c.Owner, c.ID}
	a := u.known[key]
	if a == nil {
		if u.known == nil || len(u.known) >= maxCached {
			u.known = map[userContainer]*userAnswer{}
		}
		a = &userAnswer{}
		u.known[key] = a
	}
	c.Name, c.Image = a.name, a.image
	if a.name == "" && a.tries < 3 && !u.busy[key.uid] && len(u.busy) < maxUsersAsked && !time.Now().Before(a.retry) {
		if u.busy == nil {
			u.busy = map[uint32]bool{}
		}
		u.busy[key.uid] = true
		go u.fetch(key, a)
	}
	return &c
}

func (u *userEngines) fetch(key userContainer, a *userAnswer) {
	ask := u.ask
	if ask == nil {
		ask = askUser
	}
	name, image, err := ask(key.uid, key.id)
	u.mu.Lock()
	defer u.mu.Unlock()
	delete(u.busy, key.uid)
	if err != nil {
		a.tries, a.retry = a.tries+1, time.Now().Add(5*time.Second)
		return
	}
	a.name, a.image = plain(name), plain(image)
}

func askUser(uid uint32, id string) (name, image string, err error) {
	dir := "/run/user/" + strconv.FormatUint(uint64(uid), 10)
	for _, sock := range []string{dir + "/docker.sock", dir + "/podman/podman.sock"} {
		// The user could have put a link here to an engine of someone else, so
		// what counts is who answers.
		if name, image, err = inspectAs(sock, id, int(uid), userTimeout); err == nil {
			return name, image, nil
		}
	}
	return "", "", errNoEngine
}

// plain drops what does not belong in a name, which a user can choose freely.
func plain(s string) string {
	s = strings.Map(func(r rune) rune {
		if r > unicode.MaxASCII || !unicode.IsGraphic(r) || r == ' ' || r == ',' || r == '*' {
			return -1
		}
		return r
	}, s)
	return s[:min(len(s), maxUserText)]
}

// peerUID returns the user at the other end of a Unix socket, or -1.
func peerUID(c net.Conn) int {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return -1
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return -1
	}
	uid := -1
	raw.Control(func(fd uintptr) {
		if cr, err := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED); err == nil {
			uid = int(cr.Uid)
		}
	})
	return uid
}
