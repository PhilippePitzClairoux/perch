package apps

import (
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/perch/perch/internal/event"
	"github.com/perch/perch/internal/sysmon"
)

func defs(t *testing.T) []*Definition {
	t.Helper()
	ds, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	return ds
}

func tcp(ports ...int) (out []Socket) {
	for _, p := range ports {
		out = append(out, Socket{Proto: "tcp", Port: p, Reach: ReachNetwork})
	}
	return out
}

// firstArg stands in for the scanner, which knows the options of interpreters.
func firstArg(exe string, args []string) []string {
	if len(args) > 1 && !strings.HasPrefix(args[1], "-") {
		return args[1:2]
	}
	return nil
}

func TestShippedDefinitions(t *testing.T) {
	files := fstest.MapFS{
		"etc/nginx/sites-enabled/shop": {Data: []byte("server {\n  root /srv/shop/public;\n  # root /old;\n  location /x { alias \"/data/x/\"; }\n  location /y { root html; }\n}")},
		"etc/apache2/sites-enabled/a":  {Data: []byte("<VirtualHost>\n DocumentRoot \"/var/www/blog\"\n Alias /m /srv/m\n</VirtualHost>")},
		"etc/caddy/Caddyfile":          {Data: []byte("example.com {\n\troot * /srv/caddy\n}")},
		"srv/api/app.jar":              {Data: []byte("x")},
	}
	f := finder{defs: defs(t), script: firstArg, root: func(*Process) (fs.FS, func()) { return files, func() {} }}
	for _, tc := range []struct {
		name, exe, dir, command string
		container, session      bool
		want                    string // definition, kind and folders
	}{
		{"nginx", "/usr/sbin/nginx", "/", "nginx: master process", false, false, "nginx web /srv/shop/public /data/x"},
		{"apache", "/usr/sbin/apache2", "/", "/usr/sbin/apache2 -k start", false, false, "apache web /var/www/blog /srv/m"},
		{"caddy", "/usr/bin/caddy", "/", "caddy run", false, false, "caddy web /srv/caddy"},
		{"flask", "/usr/bin/python3.13", "/opt/shop", "python3 /opt/shop/venv/bin/flask run", false, true, "python-web web /opt/shop"},
		{"gunicorn elsewhere", "/usr/bin/python3.13", "/", "python3 /opt/venv/bin/gunicorn --chdir /opt/shop app:app", false, false, "python-web web /opt/shop"},
		{"django", "/usr/bin/python3", "/srv/d", "python3 manage.py runserver", false, false, "python-web web /srv/d"},
		{"own python", "/usr/bin/python3", "/", "python3 /srv/tool/serve.py", false, false, "python ask /srv/tool"},
		{"next", "/usr/bin/node", "/srv/n", "node /srv/n/node_modules/.bin/next start", false, false, "node-web web /srv/n"},
		{"php", "/usr/bin/php8.4", "/srv/p", "php -S 0.0.0.0:80 -t public", false, false, "php-server web /srv/p"},
		{"jar", "/usr/lib/jvm/bin/java", "/", "java -Xmx1g -jar /srv/api/app.jar", false, false, "java-app web /srv/api"},
		{"kafka", "/usr/lib/jvm/bin/java", "/", "java -cp x org.apache.kafka.Kafka", false, false, "search-engine service"},
		{"postgres", "/usr/lib/postgresql/17/bin/postgres", "/var/lib/postgresql", "postgres -D x", false, false, "database service"},
		{"packaged", "/usr/sbin/cupsd", "/", "cupsd -l", false, false, " service"},
		{"self-written", "/srv/shop/server", "/", "./server", false, false, " ask /srv/shop"},
		{"home", "/home/me/server", "/home/me", "./server", false, false, " ask /home/me"},
		{"desktop", "/opt/editor/code", "/home/me", "code", false, true, " service"},
		{"loopback helper", "/usr/bin/python3", "/home/me/x", "python3 lsp.py", false, true, "python service"},
		{"own tool", "/home/me/.local/bin/tool", "/home/me/x", "tool", false, true, " service"},
		{"in a container", "/usr/local/bin/node", "/usr/src/app", "node index.js", true, false, "node ask /usr/src/app"},
	} {
		sockets := tcp(80)
		if tc.session {
			sockets[0].Reach = ReachComputer
		}
		p := &Process{PID: 1, Sockets: sockets, Exe: tc.exe, Dir: tc.dir, Args: strings.Fields(tc.command), Session: tc.session}
		if tc.container {
			p.Container = &event.Containment{ID: "0123456789ab", Name: "web"}
		}
		a := f.app(p)
		got := a.Definition + " " + a.Kind
		for _, f := range a.Folders {
			got += " " + f.Path
		}
		if got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestTooBroad(t *testing.T) {
	for dir, want := range map[string]bool{
		"/": true, "/home": true, "/home/me": true, "/home/me/": true, "/root": true, "/opt": true, "/var/lib": true, "/usr/bin": true,
		"/etc/x": true, "/usr/local": true, "/usr/local/lib": true, "/usr/share": true,
		"/home/me/shop": false, "/opt/x": false, "/var/www": false, "/var/lib/x": false, "/usr/src/app": false, "/usr/local/shop": false,
		"/usr/share/phpmyadmin": false, "/app": false, "/root/x": false,
	} {
		if TooBroad(dir) != want {
			t.Errorf("%s: %v", dir, !want)
		}
	}
}

func TestOwnDefinitions(t *testing.T) {
	dir := t.TempDir()
	file := func(name, s string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	file("a.yml", "id: nginx\nname: My nginx\nkind: web\nmatch: {program: [nginx]}\n---\nid: gitea\nname: Gitea\nkind: web\nmatch: {program: [gitea]}\nfolders:\n  - path: [/var/lib/gitea/custom]\n")
	file("b.yml", "id: bad\nname: Bad\nkind: web\nmatch: {program: [x]}\nfolders:\n  - config: [/etc/x]\n")
	ds, err := Load(dir)
	if err == nil || !strings.Contains(err.Error(), "b.yml: bad: folder source 1: config and find belong together") {
		t.Errorf("error %v", err)
	}
	var names []string
	for _, d := range ds {
		if d.ID == "nginx" || d.ID == "gitea" || d.ID == "bad" {
			names = append(names, d.Name)
		}
	}
	if slices.Sort(names); !slices.Equal(names, []string{"Gitea", "My nginx"}) || len(ds) <= 10 {
		t.Errorf("%q of %d", names, len(ds))
	}
	for _, s := range []string{"id: x\nname: X\nkind: site\nmatch: {program: [x]}", "id: x\nname: X\nkind: web", "id: x\nname: X\nkind: web\nmatch: {program: [x]}\ncolour: red",
		"id: x\nname: X\nkind: web\nmatch: {program: [x]}\nfolders: [{arg: '-d \\S+'}]", "id: x\nname: X\nkind: web\nmatch: {command: '('}"} {
		if _, err := parse([]byte(s)); err == nil {
			t.Errorf("accepted %q", s)
		}
	}
}

func TestUnit(t *testing.T) {
	for in, want := range map[string]string{
		"0::/system.slice/nginx.service\n":                                                    "nginx.service",
		"0::/user.slice/user-1000.slice/user@1000.service/app.slice/shop.service\n":           "shop.service session",
		"0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-gnome-code-1.scope\n": " session",
		"0::/system.slice/docker-0123.scope\n":                                                "",
	} {
		got, session := unitOf(in)
		if session {
			got += " session"
		}
		if got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// managerFixture has a program of the user's own in home, a folder like a home.
func managerFixture(t *testing.T) (m *Manager, procs *[]Process, folders *[]string, file string) {
	t.Helper()
	procs, folders = &[]Process{}, &[]string{}
	file = filepath.Join(t.TempDir(), "apps.json.gz")
	m = New(Config{Definitions: defs(t), File: file, Script: firstArg, OnFolders: func(f []string) { *folders = f }})
	m.listen = func() []Process { return *procs }
	return
}

func only(t *testing.T, m *Manager) App {
	t.Helper()
	l := m.List()
	if len(l) != 1 {
		t.Fatalf("%d applications: %+v", len(l), l)
	}
	return l[0]
}

func TestReview(t *testing.T) {
	m, procs, folders, file := managerFixture(t)
	dir := t.TempDir()
	app, other := filepath.Join(dir, "shop"), filepath.Join(dir, "extra")
	for _, d := range []string{app, other} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now()
	*procs = []Process{{PID: 7, Exe: app + "/server", Dir: app, Args: []string{"./server"}, Sockets: tcp(8080), Unit: "shop.service"}}
	m.Refresh(now)

	// The best guess applies before there is an answer, but does not alert.
	a := only(t, m)
	if a.Kind != KindAsk || a.Status != StatusWatched || len(a.Review) != 1 || !slices.Equal(*folders, []string{app + "/"}) {
		t.Fatalf("%+v, folders %v", a, *folders)
	}
	if !m.Watches(app+"/up/x.jpg", nil) || m.Watches(app+"/node_modules/x.js", nil) || m.Watches(app+"/x", &event.Containment{ID: "c"}) || m.IsServer(7) {
		t.Error("wrong files or processes before the answer")
	}
	if err := m.Answer(Answer{Key: a.Key, What: AnswerKind, Value: KindWeb}); err != nil {
		t.Fatal(err)
	}
	if a = only(t, m); len(a.Review) != 0 || m.ToReview() != 0 || !m.IsServer(7) {
		t.Errorf("after the answer: %+v", a)
	}

	// New ports and folders are noted on the first day, and asked about later.
	(*procs)[0].Sockets = tcp(8080, 8081, 40000)
	m.Refresh(now.Add(time.Hour))
	(*procs)[0].Sockets = append(tcp(4444, 8080, 8081, 41000), Socket{Proto: "udp", Port: 53, Reach: ReachNetwork})
	m.Refresh(now.Add(48 * time.Hour))
	a = only(t, m)
	if len(a.Review) != 1 || !strings.Contains(a.Review[0].Text, "port 4444, UDP port 53,") {
		t.Fatalf("review %+v", a.Review)
	}
	if err := m.Answer(Answer{Key: a.Key, What: AnswerAccept}); err != nil || m.ToReview() != 0 {
		t.Errorf("%v, %d to review", err, m.ToReview())
	}

	// Folders by hand
	for v, ok := range map[string]bool{other: true, "/": false, "/home/x": false, "shop": false, dir + "/none": false} {
		if err := m.Answer(Answer{Key: a.Key, What: AnswerWatch, Value: v}); (err == nil) != ok {
			t.Errorf("%s: %v", v, err)
		}
	}
	m.Answer(Answer{Key: a.Key, What: AnswerUnwatch, Value: app})
	if !slices.Equal(*folders, []string{other + "/"}) {
		t.Errorf("folders %v", *folders)
	}

	// All of it survives a restart, also while the application is not running.
	*folders = nil
	m = New(Config{Definitions: defs(t), File: file, OnFolders: func(f []string) { *folders = f }})
	if a = only(t, m); a.Kind != KindWeb || len(a.PIDs) != 0 || !slices.Equal(*folders, []string{other + "/"}) {
		t.Errorf("after a restart: %+v, folders %v", a, *folders)
	}
	if err := m.Answer(Answer{Key: a.Key, What: AnswerForget}); err != nil || m.ToReview() != 1 {
		t.Errorf("answers were not forgotten: %v", err)
	}
	if m.Answer(Answer{Key: "?", What: AnswerAccept}) == nil {
		t.Error("answer for an unknown application")
	}
}

func TestBroadFolder(t *testing.T) {
	m, procs, folders, _ := managerFixture(t)
	*procs = []Process{{PID: 7, Exe: "/usr/bin/python3", Dir: "/home/nobody-here", Args: []string{"flask", "run"}, Unit: "x.service", Sockets: tcp(80)}}
	(*procs)[0].Args = []string{"python3", "-m", "flask", "run"}
	m.Refresh(time.Now())
	a := only(t, m)
	if a.Status != StatusUnwatched || len(*folders) != 0 || len(a.Review) != 1 || !a.Review[0].Folder {
		t.Fatalf("%+v, folders %v", a, *folders)
	}
	last := a.Review[0].Options[len(a.Review[0].Options)-1]
	last.Key = a.Key
	if err := m.Answer(last); err != nil || m.ToReview() != 0 {
		t.Errorf("%v, %d to review", err, m.ToReview())
	}
}

// A container cannot make perch read files of the host.
func TestLinksOutOfContainer(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(dir+"/root/etc/nginx", 0o755)
	os.WriteFile(dir+"/secret", []byte("root /srv/secret;"), 0o600)
	if err := os.Symlink("../../../secret", dir+"/root/etc/nginx/nginx.conf"); err != nil {
		t.Fatal(err)
	}
	f := finder{defs: defs(t), root: func(*Process) (fs.FS, func()) {
		r, err := os.OpenRoot(dir + "/root")
		if err != nil {
			t.Fatal(err)
		}
		return r.FS(), func() { r.Close() }
	}}
	if a := f.app(&Process{Exe: "/usr/sbin/nginx", Container: &event.Containment{ID: "c"}}); len(a.Folders) != 0 {
		t.Errorf("followed the link: %+v", a.Folders)
	}
}

func TestSocketOf(t *testing.T) {
	for _, tc := range []struct {
		proto, local string
		own          bool
		want         Socket
	}{
		{"tcp", "0.0.0.0:80", true, Socket{Proto: "tcp", Port: 80, Reach: ReachNetwork}},
		{"tcp6", "[::]:80", true, Socket{Proto: "tcp", Port: 80, Reach: ReachNetwork}},
		{"tcp6", "[::ffff:127.0.0.1]:80", true, Socket{Proto: "tcp", Address: "127.0.0.1", Port: 80, Reach: ReachComputer}},
		{"udp", "192.0.2.1:53", true, Socket{Proto: "udp", Address: "192.0.2.1", Port: 53, Reach: ReachNetwork}},
		{"tcp", "0.0.0.0:80", false, Socket{Proto: "tcp", Port: 80, Reach: ReachContainer}},
		{"unix", "/run/x y.sock", true, Socket{Proto: "unix", Path: "/run/x y.sock", Reach: ReachFile}},
	} {
		if got, ok := socketOf(sysmon.Conn{Proto: tc.proto, Local: tc.local}, tc.own); !ok || got != tc.want {
			t.Errorf("%s %s: %+v", tc.proto, tc.local, got)
		}
	}
}

// Everything with a socket is listed, but only what may be a web application
// is asked about.
func TestAllSockets(t *testing.T) {
	m, procs, _, _ := managerFixture(t)
	udp := func(port int) Socket { return Socket{Proto: "udp", Port: port, Reach: ReachNetwork} }
	*procs = []Process{
		{PID: 1, Exe: "/home/u/game", Session: true, Sockets: []Socket{udp(40000)}},
		{PID: 2, Exe: "/usr/bin/chat", Session: true, Sockets: []Socket{{Proto: "unix", Path: "@chat", Reach: ReachFile}}},
		{PID: 3, Exe: "/home/u/helper", Session: true, Sockets: []Socket{{Proto: "tcp", Address: "127.0.0.1", Port: 9000, Reach: ReachComputer}}},
		{PID: 4, Exe: "/srv/api/run", Dir: "/srv/api", Unit: "api.service", Sockets: []Socket{{Proto: "unix", Path: "/run/api.sock", Reach: ReachFile}}},
		{PID: 5, Exe: "/home/u/mesh", Sockets: []Socket{udp(5353)}},
	}
	names := func() (out []string) {
		for _, a := range m.List() {
			out = append(out, a.Name+" "+a.Reach+" "+a.Kind)
		}
		return out
	}
	m.Refresh(time.Now())
	if got, want := names(), []string{"run file ask", "mesh network service", "helper computer service", "chat file service"}; !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
	m.Refresh(time.Now()) // the socket of the game is still there
	if got := names(); len(got) != 5 || !slices.Contains(got, "game network service") {
		t.Errorf("second time: %q", got)
	}
}

// A published port belongs to the application in the container.
func TestPublish(t *testing.T) {
	ip := netip.MustParseAddr("172.17.0.2")
	web := &Process{PID: 9, Container: &event.Containment{ID: "c"}, Sockets: []Socket{{Proto: "tcp", Port: 80, Reach: ReachContainer}}}
	at := map[netip.Addr][]*Process{ip: {web}}
	proxy := func(exe, port string) *Process {
		return &Process{Exe: exe, Sockets: tcp(8080), Args: []string{"docker-proxy", "-proto", "tcp", "-host-ip", "0.0.0.0", "-host-port", "8080",
			"-container-ip", "172.17.0.2", "-container-port", port}}
	}
	if publish(proxy("/tmp/docker-proxy", "80"), at) || publish(proxy("/usr/bin/docker-proxy", "81"), at) {
		t.Error("a program hides behind a container")
	}
	if !publish(proxy("/usr/bin/docker-proxy", "80"), at) || farthest(web.Sockets) != ReachNetwork || web.Sockets[1].Publishes != 80 {
		t.Errorf("sockets %+v", web.Sockets)
	}
}

// An update does not ask about UDP ports that it had not looked at before.
func TestUDPAfterUpdate(t *testing.T) {
	r := &record{App: App{Kind: KindWeb}, First: time.Now().Add(-72 * time.Hour), KnownPorts: []int{80}}
	m, procs, _, _ := managerFixture(t)
	*procs = []Process{{PID: 1, Exe: "/usr/sbin/nginx", Unit: "nginx.service", Sockets: append(tcp(80), Socket{Proto: "udp", Port: 443, Reach: ReachNetwork})}}
	m.records["nginx @ nginx.service"] = r
	m.Refresh(time.Now())
	if len(r.KnownUDP) != 1 || strings.Contains(fmt.Sprintf("%+v", only(t, m).Review), "443") {
		t.Errorf("%+v", r)
	}
}
