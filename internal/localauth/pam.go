package localauth

/*
#cgo LDFLAGS: -ldl
#include <dlfcn.h>
#include <stdlib.h>
#include <string.h>

// libpam is loaded at run time so that building needs no PAM headers. These
// are the parts of its stable ABI (Linux-PAM) that are used here.
struct pam_message  { int msg_style; const char *msg; };
struct pam_response { char *resp; int resp_retcode; };
struct pam_conv {
	int (*conv)(int, const struct pam_message **, struct pam_response **, void *);
	void *appdata_ptr;
};
enum {
	PAM_SUCCESS = 0, PAM_BUF_ERR = 5, PAM_CONV_ERR = 19,
	PAM_PROMPT_ECHO_OFF = 1, PAM_PROMPT_ECHO_ON = 2, PAM_ERROR_MSG = 3, PAM_TEXT_INFO = 4,
	PAM_USER = 2, PAM_MAX_NUM_MSG = 32,
	PAM_DISALLOW_NULL_AUTHTOK = 1, PAM_SILENT = 0x8000,
};

static int (*p_start)(const char *, const char *, const struct pam_conv *, void **);
static int (*p_end)(void *, int);
static int (*p_authenticate)(void *, int);
static int (*p_acct_mgmt)(void *, int);
static int (*p_get_item)(const void *, int, const void **);

static int perch_pam_load(void) {
	void *h = dlopen("libpam.so.0", RTLD_NOW | RTLD_GLOBAL);
	if (!h)
		return 0;
	p_start = dlsym(h, "pam_start");
	p_end = dlsym(h, "pam_end");
	p_authenticate = dlsym(h, "pam_authenticate");
	p_acct_mgmt = dlsym(h, "pam_acct_mgmt");
	p_get_item = dlsym(h, "pam_get_item");
	return p_start && p_end && p_authenticate && p_acct_mgmt && p_get_item;
}

struct attempt { const char *password; int asked; };

// Answers the first hidden prompt with the password. Anything else that wants
// input (a second factor, a new password) cannot be served and fails.
static int perch_conv(int n, const struct pam_message **msg, struct pam_response **out, void *data) {
	struct attempt *a = data;
	struct pam_response *r;

	if (n <= 0 || n > PAM_MAX_NUM_MSG)
		return PAM_CONV_ERR;
	r = calloc(n, sizeof(*r));
	if (!r)
		return PAM_BUF_ERR;
	for (int i = 0; i < n; i++) {
		switch (msg[i]->msg_style) {
		case PAM_PROMPT_ECHO_OFF:
			if (a->asked++)
				goto fail;
			r[i].resp = strdup(a->password);
			if (!r[i].resp)
				goto fail;
			break;
		case PAM_ERROR_MSG:
		case PAM_TEXT_INFO:
			break;
		default:
			goto fail;
		}
	}
	*out = r;
	return PAM_SUCCESS;
fail:
	for (int i = 0; i < n; i++) {
		if (r[i].resp) {
			explicit_bzero(r[i].resp, strlen(r[i].resp));
			free(r[i].resp);
		}
	}
	free(r);
	return PAM_CONV_ERR;
}

// Returns a PAM status. *asked tells whether the password was requested, and
// *name is the account PAM settled on (malloc'd).
static int perch_pam_check(const char *service, const char *user, const char *password, int *asked, char **name) {
	struct attempt a = { password, 0 };
	struct pam_conv conv = { perch_conv, &a };
	const void *item = NULL;
	void *h = NULL;
	int rc = p_start(service, user, &conv, &h);

	if (rc != PAM_SUCCESS)
		return rc;
	rc = p_authenticate(h, PAM_SILENT | PAM_DISALLOW_NULL_AUTHTOK);
	if (rc == PAM_SUCCESS)
		rc = p_acct_mgmt(h, PAM_SILENT | PAM_DISALLOW_NULL_AUTHTOK);
	if (rc == PAM_SUCCESS && (rc = p_get_item(h, PAM_USER, &item)) == PAM_SUCCESS && item)
		*name = strdup(item);
	*asked = a.asked;
	p_end(h, rc);
	return rc;
}

static void perch_wipe(char *s) { explicit_bzero(s, strlen(s)); free(s); }
*/
import "C"

import (
	"sync"
	"unsafe"
)

var loadPAM = sync.OnceValue(func() bool { return C.perch_pam_load() != 0 })

// pamCheck verifies password for user and returns the resulting account name.
func pamCheck(service, user, password string) (name string, ok bool) {
	cs, cu, cp := C.CString(service), C.CString(user), C.CString(password)
	defer C.free(unsafe.Pointer(cs))
	defer C.free(unsafe.Pointer(cu))
	defer C.perch_wipe(cp)
	var asked C.int
	var cn *C.char
	rc := C.perch_pam_check(cs, cu, cp, &asked, &cn)
	if cn != nil {
		name = C.GoString(cn)
		C.free(unsafe.Pointer(cn))
	}
	// A stack that succeeds without asking for the password (a touched
	// fingerprint reader, a "root may do anything" rule) proves nothing about
	// who is at the browser.
	return name, rc == C.PAM_SUCCESS && asked > 0 && name != ""
}
