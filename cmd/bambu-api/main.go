// Command bambu-api exposes everything the Bambu Handy app can do as a plain
// HTTP/JSON API: cloud login, the full cloud REST surface (396 endpoints), and
// printer control over MQTT (90 commands, live state, event stream) in cloud or
// LAN mode.
package main

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/lordbagel42/bambu-rea/internal/api"
	"github.com/lordbagel42/bambu-rea/internal/store"
	sdktelemetry "github.com/lordbagel42/bambu-rea/internal/telemetry"
	"github.com/lordbagel42/bambu-rea/pkg/bambu/cloud"
	"github.com/lordbagel42/bambu-rea/pkg/bambu/telemetry"
)

// version is stamped by the Docker build (-ldflags -X main.version=...).
var version = "dev"

func main() {
	if err := run(); err != nil {
		log.Print(err)
		os.Exit(1)
	}
}

func run() error {
	// Secrets can come from a file the deployment mounts read-only (as the
	// homelab Nomad job does) instead of the process environment, which the
	// scheduler's UI would show.
	if f := os.Getenv("BAMBU_ENV_FILE"); f != "" {
		if err := loadEnvFile(f); err != nil {
			return err
		}
	}
	var (
		addr       = flag.String("addr", envOr("BAMBU_API_ADDR", ":8080"), "listen address")
		region     = flag.String("region", envOr("BAMBU_REGION", "intl"), "cloud region: intl|china")
		apiKey     = flag.String("api-key", "", "if set, every request must carry X-API-Key (or BAMBU_API_KEY)")
		hardwareID = flag.String("hardware-id", envOr("BAMBU_HARDWARE_ID", "bambu-rea"), "stable id used in the MQTT client id and X-BBL-Device-ID")
		certFile   = flag.String("app-cert", os.Getenv("BAMBU_APP_CERT"), "optional PEM file with a captured IoT app certificate")
		keyFile    = flag.String("app-key", os.Getenv("BAMBU_APP_KEY"), "optional PEM file with the app certificate private key")
		crlFile    = flag.String("app-crl", os.Getenv("BAMBU_APP_CRL"), "optional PEM file with the app certificate CRL (sent to printers on app_cert_install)")
		idle       = flag.Duration("mqtt-idle", 15*time.Minute, "close MQTT sessions idle for this long")
		lanCA      = flag.String("lan-ca", os.Getenv("BAMBU_LAN_CA"), "optional extra PEM CA bundle trusted for LAN printers")
		dbPath     = flag.String("db", os.Getenv("BAMBU_DB"), "SQLite file for accounts and API keys; enables /login, /v1/keys and /mcp")
		dataKey    = flag.String("data-key", "", "64 hex chars (32 bytes) used to encrypt stored Bambu tokens; strongly recommended with -db (or BAMBU_DATA_KEY)")
		publicURL  = flag.String("public-url", os.Getenv("BAMBU_PUBLIC_URL"), "externally visible base URL, e.g. https://bambuapi.example.com")
		cors       = flag.String("cors-origins", os.Getenv("BAMBU_CORS_ORIGINS"), "comma-separated browser origins allowed to call the API (\"*\" for any)")
		tunnelBin  = flag.String("tunnel-bin", os.Getenv("BAMBU_TUNNEL_BIN"), "bambu-tunnel executable for camera streaming (default: found on PATH)")
		tunnelLib  = flag.String("tunnel-lib", os.Getenv("BAMBU_SOURCE_LIB"), "libBambuSource.so (Bambu Studio network plugin) loaded by bambu-tunnel")
		tunnelLogs = flag.Bool("tunnel-logs", os.Getenv("BAMBU_TUNNEL_LOGS") == "1", "log the network plugin's own messages")
		printBin   = flag.String("print-bin", os.Getenv("BAMBU_PRINT_BIN"), "bambu-print executable for Studio-signed cloud print (default: found on PATH)")
		printLib   = flag.String("print-lib", os.Getenv("BAMBU_NETWORKING_LIB"), "libbambu_networking.so (Bambu Studio network plugin) loaded by bambu-print")
		printLogs  = flag.Bool("print-logs", os.Getenv("BAMBU_PRINT_LOGS") == "1", "log bambu-print's diagnostics")
	)
	flag.Parse()
	dir := os.Getenv("BAMBU_TELEMETRY_DIR")
	if dir == "" {
		if *dbPath != "" {
			dir = filepath.Join(filepath.Dir(*dbPath), "telemetry")
		} else {
			cache, err := os.UserCacheDir()
			if err != nil {
				return errors.New("set BAMBU_TELEMETRY_DIR to a writable private directory")
			}
			dir = filepath.Join(cache, "bambu-rea", "telemetry")
		}
	}
	shutdownTelemetry, err := sdktelemetry.Setup(context.Background(), dir, version)
	if err != nil {
		return err
	}
	defer func() {
		telemetry.Event(context.Background(), "service.stopped")
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if shutdownTelemetry(ctx) != nil {
			log.Print("telemetry shutdown incomplete")
		}
	}()
	telemetry.Event(context.Background(), "service.starting")
	// Secrets are not flag defaults: -h and flag errors print defaults.
	if *apiKey == "" {
		*apiKey = os.Getenv("BAMBU_API_KEY")
	}
	if *dataKey == "" {
		*dataKey = os.Getenv("BAMBU_DATA_KEY")
	}

	reg, ok := cloud.RegionByName(*region)
	if !ok {
		return fmt.Errorf("unknown region %q", *region)
	}
	var appCert *cloud.AppCert
	if *certFile != "" || *keyFile != "" {
		if *certFile == "" || *keyFile == "" {
			return errors.New("-app-cert and -app-key must be given together")
		}
		certPEM, err := os.ReadFile(*certFile)
		if err != nil {
			return err
		}
		keyPEM, err := os.ReadFile(*keyFile)
		if err != nil {
			return err
		}
		var crlPEM []byte
		if *crlFile != "" {
			if crlPEM, err = os.ReadFile(*crlFile); err != nil {
				return err
			}
		}
		appCert, err = cloud.ParseAppCert(string(certPEM), string(keyPEM), string(crlPEM))
		if err != nil {
			return err
		}
		log.Printf("using supplied app certificate %s", appCert.CertID)
	}

	var extraRoots [][]byte
	if *lanCA != "" {
		pemBytes, err := os.ReadFile(*lanCA)
		if err != nil {
			return err
		}
		extraRoots = append(extraRoots, pemBytes)
	}
	var st *store.Store
	if *dbPath != "" {
		var key []byte
		if *dataKey != "" {
			k, err := hex.DecodeString(strings.TrimSpace(*dataKey))
			if err != nil || len(k) != 32 {
				return errors.New("-data-key must be 64 hex characters (32 bytes)")
			}
			key = k
		} else {
			log.Print("warning: -db without -data-key stores Bambu tokens unencrypted")
		}
		var err error
		if st, err = store.Open(*dbPath, key); err != nil {
			return err
		}
		defer st.Close()
	}
	var origins []string
	for _, o := range strings.Split(*cors, ",") {
		if o = strings.TrimSpace(o); o != "" {
			origins = append(origins, o)
		}
	}
	srv := api.New(api.Config{
		Region:        reg,
		APIKey:        *apiKey,
		HardwareID:    *hardwareID,
		AppCert:       appCert,
		IdleAfter:     *idle,
		LANExtraRoots: extraRoots,
		Store:         st,
		PublicURL:     strings.TrimRight(*publicURL, "/"),
		CORSOrigins:   origins,
		TunnelHelper:  *tunnelBin,
		TunnelLib:     *tunnelLib,
		TunnelLogs:    *tunnelLogs,
		PrintHelper:   *printBin,
		PrintLib:      *printLib,
		PrintLogs:     *printLogs,
	})
	hs := &http.Server{
		Addr:              *addr,
		Handler:           srv,
		ReadHeaderTimeout: 10 * time.Second,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	shutdownDone := make(chan struct{})
	go func() {
		defer close(shutdownDone)
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = hs.Shutdown(shutdownCtx)
		srv.Close()
	}()
	log.Printf("bambu-api %s listening on %s (region %s, %d cloud endpoints, %d printer commands, accounts %s)", version, *addr, reg.Name, len(cloud.Endpoints), srv.CommandCount(), map[bool]string{true: "persisted in " + *dbPath, false: "not persisted"}[st != nil])
	telemetry.Event(context.Background(), "service.listening")
	listenErr := hs.ListenAndServe()
	// ListenAndServe returns as soon as Shutdown starts; wait for the camera
	// helpers and MQTT sessions to be closed before exiting.
	stop()
	<-shutdownDone
	if errors.Is(listenErr, http.ErrServerClosed) {
		return nil
	}
	return listenErr
}

// loadEnvFile sets KEY=VALUE lines from a dotenv-style file into the process
// environment without overriding variables that are already set.
func loadEnvFile(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			// Never echo the line: the file holds secrets.
			return fmt.Errorf("%s: line %d is not KEY=VALUE", path, n)
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
			v = v[1 : len(v)-1]
		}
		if _, set := os.LookupEnv(k); !set {
			if err := os.Setenv(k, v); err != nil {
				return err
			}
		}
	}
	return sc.Err()
}

func envOr(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}
