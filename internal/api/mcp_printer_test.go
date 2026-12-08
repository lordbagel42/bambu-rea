package api

import (
	"archive/zip"
	"bytes"
	"testing"
)

func zip3MF(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		w.Write([]byte(content))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// print_file reads the plates, nozzle and printer model, and fills the
// printer_model_id OrcaSlicer leaves empty, which Bambu Cloud requires.
func TestSliced3MFInspectAndPatch(t *testing.T) {
	sliceInfo := `<config><plate><metadata key="printer_model_id" value=""/><metadata key="nozzle_diameters" value="0.6"/></plate></config>`
	data := zip3MF(t, map[string]string{
		"Metadata/plate_1.gcode":           "G28\n",
		"Metadata/plate_3.gcode":           "G28\n",
		"Metadata/slice_info.config":       sliceInfo,
		"3D/3dmodel.model":                 "<model/>",
		"Metadata/project_settings.config": `{"printer_model": "Bambu Lab A1 mini", "nozzle_diameter": ["0.6"]}`,
	})
	info, err := inspectSliced3MF(data)
	if err != nil {
		t.Fatal(err)
	}
	if info.nozzleDiameter != "0.6" || info.printerModelID != "" || len(info.plates) != 2 || modelKey(info.printerModel) != modelKey("A1 mini") || modelKey(info.printerModel) == modelKey("A1") {
		t.Fatalf("inspect: %+v", info)
	}
	patched, err := setPrinterModelID(data, "N1")
	if err != nil {
		t.Fatal(err)
	}
	info, err = inspectSliced3MF(patched)
	if err != nil || info.printerModelID != "N1" || len(info.plates) != 2 {
		t.Fatalf("patched: %+v %v", info, err)
	}

	if _, err := inspectSliced3MF(zip3MF(t, map[string]string{"3D/3dmodel.model": "<model/>"})); err == nil {
		t.Fatal("an unsliced 3MF must be rejected")
	}
}
