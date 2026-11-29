package cloudprint

import (
	"embed"
	"os"
	"path/filepath"
)

//go:embed certs/slicer_base64.cer certs/printer.cer
var certFS embed.FS

// WriteCerts writes Bambu Studio's public cloud/printer CA bundles
// (slicer_base64.cer and printer.cer) into dir so libbambu_networking.so can
// load them via bambu_network_set_cert_file.
func WriteCerts(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	for _, name := range []string{"slicer_base64.cer", "printer.cer"} {
		data, err := certFS.ReadFile("certs/" + name)
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			return err
		}
	}
	return nil
}
