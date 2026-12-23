package mitre

// unseen says why perch has no rule for a technique. Remove the entry when a
// rule is added; TestCatalogIsDecided checks that each technique has either.
var unseen = map[string]string{
	// Only the content of network traffic shows these, and perch does not read
	// it.
	"T1001.001": "needs the content of network traffic",
	"T1001.003": "needs the content of network traffic",
	"T1568.003": "needs the content of network traffic; the connection itself looks normal",
	"T1565.002": "needs the content of network traffic at both ends",
	"T1659":     "needs the content of network traffic",
	"T1104":     "each stage is a normal connection; they are reported one by one",

	// What makes them special is inside a file, and looks like harmless code.
	"T1027.005": "a changed tool looks like a new one; its behaviour is reported",
	"T1027.006": "happens inside the browser; what is then opened or run is reported",
	"T1027.017": "happens inside the browser; what is then opened or run is reported",
	"T1027.014": "changed code looks like other code; its behaviour is reported",
	"T1027.016": "added code looks like other code; its behaviour is reported",
	"T1480.001": "the program decides by itself; the questions it asks the system are reported",
	"T1560.003": "happens inside the program, without a tool or library to recognise",
	"T1564.007": "needs a look inside office documents, and affects Microsoft Office",

	// Known only as another technique.
	"T1055.014": "reported as PTRACE_INJECTION or PROC_MEM_WRITE, which it needs",
	"T1565.003": "reported as a write to the memory of another process or a changed program",
	"T1685.003": "reported as a changed program or a stopped service",

	// They happen on other systems.
	"T1195.003": "happens before the machine is delivered",
	"T1199":     "looks like a normal login of a partner",
	"T1566.004": "happens on the telephone",
	"T1684.001": "happens between people",
	"T1621":     "the requests are sent by the login provider, not this machine",
	"T1665":     "happens on the attacker's own servers",
	"T1499.003": "needs knowledge of the application; floods of connections are reported",
}
