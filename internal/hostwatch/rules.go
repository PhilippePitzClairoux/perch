package hostwatch

import "github.com/perch/perch/internal/detect"

// Alert identities of the host checks.
var (
	MetaUSB = detect.Meta{ID: "USB_DEVICE_CONNECTED", Name: "USB device plugged in",
		Severity: detect.SevLow, MITRE: []string{"T1200", "T1674", "T1052.001", "T1219.003"}}
	MetaGatewayMAC = detect.Meta{ID: "GATEWAY_MAC_CHANGED", Name: "Router answers from another network card",
		Severity: detect.SevHigh, MITRE: []string{"T1557.002"}}
	MetaGateway = detect.Meta{ID: "DEFAULT_GATEWAY_CHANGED", Name: "Traffic is sent through another router",
		Severity: detect.SevLow, MITRE: []string{"T1557.003"}}
	MetaRenamed = detect.Meta{ID: "PROCESS_CHANGED_NAME", Name: "Running process gave itself the name of a system process",
		Severity: detect.SevHigh, MITRE: []string{"T1036.011"}}
	MetaTempLibrary = detect.Meta{ID: "LIBRARY_FROM_TEMP", Name: "Program code loaded from a temporary folder",
		Severity: detect.SevMedium, MITRE: []string{"T1129", "T1574.006"}}
	MetaCPU = detect.Meta{ID: "SUSTAINED_CPU_USE", Name: "Process keeps the processor busy",
		Severity: detect.SevLow, MITRE: []string{"T1496.001"}}
	MetaSYNFlood = detect.Meta{ID: "SYN_FLOOD", Name: "Flood of half-open connections",
		Severity: detect.SevHigh, MITRE: []string{"T1499.001"}}
	MetaUpload = detect.Meta{ID: "LARGE_UPLOAD", Name: "Unusual amount of data sent out",
		Severity: detect.SevLow, MITRE: []string{"T1020", "T1496.002"}}
)

// Metas lists every host check (for listings and coverage).
func Metas() []detect.Meta {
	return []detect.Meta{MetaUSB, MetaGatewayMAC, MetaGateway, MetaRenamed, MetaTempLibrary, MetaCPU, MetaSYNFlood, MetaUpload}
}
