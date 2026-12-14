// Command dns-ui is the DNS-UI panel and node in one binary.
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/mcp"
	"github.com/Sir-MmD/dns-ui/internal/migrate"
	"github.com/Sir-MmD/dns-ui/internal/node"
	"github.com/Sir-MmD/dns-ui/internal/panel"
	"github.com/Sir-MmD/dns-ui/internal/store"
	"github.com/Sir-MmD/dns-ui/internal/version"
	"golang.org/x/sys/unix"
)

func dataDir() string {
	if d := os.Getenv("DNS_UI_DIR"); d != "" {
		return d
	}
	return "/etc/dns-ui"
}

// usage is all a person needs: the menu. The other commands (run, version, uri, setting,
// node join) are for systemd and the installers.
func usage() {
	fmt.Println("DNS-UI " + version.Version + "\n\nRun dns-ui as root to open the menu.")
}

func main() {
	args := os.Args[1:]
	if len(args) == 0 {
		menu()
		return
	}
	var err error
	switch args[0] {
	case "run":
		err = run()
	case "version", "-v", "--version":
		fmt.Printf("dns-ui %s", version.Version)
		if version.Commit != "" {
			fmt.Printf(" (%s, built %s)", version.Commit, version.Built)
		}
		fmt.Println()
	case "uri":
		err = printURI()
	case "setting", "settings":
		err = setting(args[1:])
	case "mcp":
		err = runMCPBridge(args[1:])
	case "migrate-db", "migrate":
		err = runMigrateDB(args[1:])
	case "node":
		if len(args) >= 2 && args[1] == "join" {
			// the token comes in DNS_UI_JOIN (node.sh), or as the next argument
			token, rest := os.Getenv("DNS_UI_JOIN"), args[2:]
			if token == "" && len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
				token, rest = rest[0], rest[1:]
			}
			fs := flag.NewFlagSet("join", flag.ExitOnError)
			port := fs.Int("port", 0, "node API port")
			insecure := fs.Bool("insecure", false, "skip the CA fingerprint check")
			fs.Parse(rest)
			if token == "" {
				usage()
				os.Exit(2)
			}
			var st *node.State
			st, err = node.Join(dataDir(), token, *port, *insecure)
			if err == nil {
				fmt.Printf("Joined the panel as %s (node API on port %d).\n", st.Name, st.Port)
			}
		} else {
			usage()
		}
	case "menu":
		menu()
	case "help", "-h", "--help":
		usage()
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		os.Exit(1)
	}
}

func run() error {
	dir := dataDir()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	// SIGHUP restarts: exit 3, and systemd or Docker's restart policy starts it again (the
	// menu's Restart in a container, where there is no systemctl)
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	freshNode := !node.IsJoined(dir) && !fileExists(filepath.Join(dir, "pki", "ca.crt"))
	// a container joins its panel on its first start: what node.sh does on a server
	if tok := os.Getenv("DNS_UI_JOIN"); tok != "" && freshNode {
		st, err := node.Join(dir, tok, 0, false)
		if err != nil {
			return fmt.Errorf("joining the panel (DNS_UI_JOIN): %w", err)
		}
		fmt.Fprintf(os.Stderr, "Joined the panel as %s (node API on port %d).\n", st.Name, st.Port)
	}
	if node.IsJoined(dir) {
		log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
		rctx, cancel := context.WithCancel(ctx)
		restart := false
		go func() {
			select {
			case <-hup:
				restart = true
				cancel()
			case <-rctx.Done():
			}
		}()
		err := node.Run(rctx, dir, log)
		cancel()
		if restart {
			os.Exit(3)
		}
		return err
	}
	if err := panel.ApplyStagedRestore(dir); err != nil {
		return fmt.Errorf("restore: %w", err)
	}
	p, err := panel.Open(dir)
	if err != nil {
		return err
	}
	defer p.Close()
	if p.DB.AdminCount() == 0 {
		// a container's first start takes its settings from the environment, as install.sh's
		// questions do on a server
		if err := firstStartEnv(p.DB); err != nil {
			return err
		}
	}
	if p.DB.AdminCount() == 0 {
		// first start without the installer or DNS_UI_USERNAME: a random login, printed once
		// to the journal (or docker logs)
		user, pass := store.RandomAlnum(10), store.RandomAlnum(16)
		gen, rev, err := config.ReadGeneralRevision(p.DB)
		if err != nil {
			return err
		}
		if err := p.DB.SetAdmin(user, pass); err != nil {
			return err
		}
		if gen.Path == "/" {
			gen.Path = "/" + store.RandomAlnum(12) + "/"
			if _, err := p.DB.PutVersionedJSON(config.KeyGeneral, gen, rev); err != nil {
				return err
			}
		}
		fmt.Fprintf(os.Stderr, "First start. Panel: %s  Username: %s  Password: %s\n", panelURI(p.DB), user, pass)
	}
	restart := false
	rctx, cancel := context.WithCancel(ctx)
	go func() {
		select {
		case <-p.RestartRequested():
			restart = true
			cancel()
		case <-hup:
			restart = true
			cancel()
		case <-rctx.Done():
		}
	}()
	err = p.Run(rctx)
	cancel()
	if restart {
		p.Close()
		time.Sleep(300 * time.Millisecond)
		os.Exit(3) // systemd (or Docker's restart policy) starts us again
	}
	return err
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

// firstStartEnv applies the DNS_UI_* settings of a new container: sign-in, panel address and
// HTTPS. Later starts leave them alone, so a changed password stays changed.
func firstStartEnv(db *store.DB) error {
	in := settingsIn{user: os.Getenv("DNS_UI_USERNAME"), pass: os.Getenv("DNS_UI_PASSWORD"), path: os.Getenv("DNS_UI_PATH"),
		domain: os.Getenv("DNS_UI_DOMAIN"), ssl: os.Getenv("DNS_UI_SSL"), email: os.Getenv("DNS_UI_EMAIL")}
	if v := os.Getenv("DNS_UI_PORT"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return errors.New("DNS_UI_PORT is not a number")
		}
		in.port = n
	}
	if in == (settingsIn{}) {
		return nil
	}
	if (in.user == "") != (in.pass == "") {
		return errors.New("set DNS_UI_USERNAME and DNS_UI_PASSWORD together")
	}
	if in.ssl == "" && in.domain != "" {
		in.ssl = "http" // a domain or IP for the panel means Let's Encrypt
	}
	in.first = true
	if err := applySettingsDB(db, in); err != nil {
		return fmt.Errorf("first start settings: %w", err)
	}
	fmt.Fprintln(os.Stderr, "First start: the DNS_UI_* settings are applied.")
	return nil
}

func openDB() (*store.DB, error) {
	dir := dataDir()
	if node.IsJoined(dir) {
		return nil, errors.New("this server is a node: its settings live on the panel")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return store.OpenEnv(context.Background(), dir, nil)
}

// settingsIn is what `dns-ui setting` (install.sh) and the DNS_UI_* first start variables set.
type settingsIn struct {
	user, pass, path, domain, ssl, email string
	port                                 int
	reset2fa, show                       bool
	first                                bool // the first start: applied before DNS-UI runs, so quiet
}

func setting(args []string) error {
	fs := flag.NewFlagSet("setting", flag.ExitOnError)
	user := fs.String("username", "", "admin username")
	pass := fs.String("password", "", "admin password (or DNS_UI_PASSWORD, which ps does not show)")
	port := fs.Int("port", 0, "panel port")
	path := fs.String("path", "", "panel path, like /secret/")
	reset2fa := fs.Bool("reset-2fa", false, "turn two-factor sign-in off")
	domain := fs.String("domain", "", "panel address for SSL and node links: a domain or an IP address")
	sslMethod := fs.String("ssl", "", "none, or http for Let's Encrypt (a certificate is asked for once the panel runs)")
	email := fs.String("email", "", "email for Let's Encrypt (optional)")
	show := fs.Bool("show", false, "print the current settings")
	fs.Parse(args)
	in := settingsIn{user: *user, pass: *pass, port: *port, path: *path, domain: *domain, ssl: *sslMethod, email: *email, reset2fa: *reset2fa, show: *show}
	// install.sh passes the password in the environment, which ps does not show. A container
	// keeps its first start DNS_UI_PASSWORD for good, so there it would undo later changes.
	if in.pass == "" && !version.Docker() {
		in.pass = os.Getenv("DNS_UI_PASSWORD")
	}
	return applySettings(in)
}

func applySettings(in settingsIn) error {
	db, err := openDB()
	if err != nil {
		return err
	}
	defer db.Close()
	return applySettingsDB(db, in)
}

func applySettingsDB(db *store.DB, in settingsIn) error {
	user, pass, port, path, domain, sslMethod, email, reset2fa, show := &in.user, &in.pass, &in.port, &in.path, &in.domain, &in.ssl, &in.email, &in.reset2fa, &in.show
	gen, rev, err := config.ReadGeneralRevision(db)
	if err != nil {
		return err
	}
	if *user != "" || *pass != "" {
		a, err := db.FirstAdmin()
		u, pw := *user, *pass
		if err == nil {
			if u == "" {
				u = a.Username
			}
			if pw == "" {
				return errors.New("give --password too")
			}
		} else if u == "" || pw == "" {
			return errors.New("give --username and --password")
		}
		if err := db.SetAdmin(u, pw); err != nil {
			return err
		}
		if !in.first {
			fmt.Println("Sign-in changed.")
		}
	}
	if *port != 0 {
		if *port < 1 || *port > 65535 {
			return errors.New("the port must be between 1 and 65535")
		}
		gen.Port = *port
	}
	if *path != "" {
		p := *path
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		if !strings.HasSuffix(p, "/") {
			p += "/"
		}
		if !config.ValidPath(p) {
			return errors.New("the path may only have letters, digits and . _ ~ - /")
		}
		gen.Path = p
	}
	if *domain != "" {
		d := strings.ToLower(strings.TrimSpace(*domain))
		if !config.ValidHost(d) {
			return errors.New("the address must be a domain like panel.example.com or an IP address")
		}
		gen.Domain = d
	}
	if *port != 0 || *path != "" || *domain != "" {
		if _, err := db.PutVersionedJSON(config.KeyGeneral, gen, rev); err != nil {
			return err
		}
		switch {
		case in.first:
		case version.Docker():
			fmt.Println("Panel address changed. Restart the container to apply: docker restart dns-ui")
		default:
			fmt.Println("Panel address changed. Restart to apply: systemctl restart dns-ui")
		}
	}
	if *sslMethod != "" || *email != "" {
		ssl, err := config.ReadSSL(db)
		if err != nil {
			return err
		}
		switch *sslMethod {
		case "":
		case "none", "http":
			ssl.Method = *sslMethod
		default:
			return errors.New("--ssl is none or http")
		}
		if *email != "" {
			ssl.Email = strings.TrimSpace(*email)
		}
		if ssl.Method == "http" && gen.Domain == "" {
			return errors.New("Let's Encrypt needs the panel address: give --domain too")
		}
		if err := db.PutJSON(config.KeySSL, ssl); err != nil {
			return err
		}
		if !in.first {
			fmt.Println("SSL changed.")
		}
	}
	if *reset2fa {
		a, err := db.FirstAdmin()
		if err != nil {
			return err
		}
		a.TOTPSecret = ""
		db.UpdateAdmin(a)
		fmt.Println("Two-factor sign-in is off.")
	}
	if *show {
		a, _ := db.FirstAdmin()
		name := ""
		if a != nil {
			name = a.Username
		}
		fmt.Printf("Username: %s\nPort: %d\nPath: %s\nDomain: %s\nSSL: %s\n", name, gen.Port, gen.Path, gen.Domain, config.LoadSSL(db).Method)
	}
	return nil
}

func panelURI(db *store.DB) string {
	gen := config.LoadGeneral(db)
	ssl := config.LoadSSL(db)
	scheme := "http"
	if ssl.Method != "none" && ssl.Method != "" {
		// https only once there is a certificate: Let's Encrypt may not have answered yet
		if _, err := tls.LoadX509KeyPair(ssl.CertPath, ssl.KeyPath); err == nil {
			scheme = "https"
		}
	}
	host := gen.Domain
	if host == "" {
		host, _ = panel.PublicAddrs()
	}
	return fmt.Sprintf("%s://%s%s", scheme, net.JoinHostPort(host, strconv.Itoa(gen.Port)), gen.Path)
}

func printURI() error {
	db, err := openDB()
	if err != nil {
		return err
	}
	defer db.Close()
	fmt.Println(panelURI(db))
	return nil
}

func runMCPBridge(args []string) error {
	fs := flag.NewFlagSet("mcp", flag.ExitOnError)
	endpoint := fs.String("url", os.Getenv("DNS_UI_URL"), "panel base URL or /api/v1/mcp URL (or DNS_UI_URL)")
	token := fs.String("token", os.Getenv("DNS_UI_TOKEN"), "API bearer token (or DNS_UI_TOKEN)")
	insecure := fs.Bool("insecure", false, "skip TLS certificate verification")
	fs.Parse(args)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return mcp.RunStdioBridge(ctx, *endpoint, *token, *insecure, os.Stdin, os.Stdout)
}

func runMigrateDB(args []string) error {
	dir := dataDir()
	defaultDSN := ""
	if cfg, err := store.ConfigFromEnv(dir); err == nil {
		defaultDSN = cfg.URL
	}
	fs := flag.NewFlagSet("migrate-db", flag.ExitOnError)
	sqlitePath := fs.String("sqlite", filepath.Join(dir, "dns-ui.db"), "path to legacy SQLite dns-ui.db")
	dsn := fs.String("dsn", defaultDSN, "PostgreSQL connection string (default from DNS_UI_DATABASE_URL or database.env)")
	includeLogs := fs.Bool("include-logs", true, "migrate historical DNS, connection, and syslog tables")
	logsDays := fs.Int("logs-days", 31, "number of most recent log days to migrate (0 for all)")
	batchSize := fs.Int("batch-size", 5000, "rows per copy batch")
	dryRun := fs.Bool("dry-run", false, "read and report source counts without writing to PostgreSQL")
	fs.Parse(args)

	if *dsn == "" {
		return errors.New("PostgreSQL DSN is required (pass --dsn, set DNS_UI_DATABASE_URL, or configure database.env)")
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	rep, err := migrate.Run(ctx, migrate.Options{
		SQLitePath:  *sqlitePath,
		DSN:         *dsn,
		IncludeLogs: *includeLogs,
		LogsDays:    *logsDays,
		BatchSize:   *batchSize,
		DryRun:      *dryRun,
	})
	if err != nil {
		return err
	}
	fmt.Printf("%-16s %12s %12s %12s\n", "TABLE", "SOURCE", "DEST", "INSERTED")
	for _, t := range rep.Tables {
		fmt.Printf("%-16s %12d %12d %12d\n", t.Table, t.Source, t.Dest, t.Inserted)
	}
	return nil
}

// ---- menu (pacman style, like build.sh and install.sh) ----

var color = os.Getenv("NO_COLOR") == "" && isTerminal(os.Stdout)

func isTerminal(f *os.File) bool {
	_, err := unix.IoctlGetTermios(int(f.Fd()), unix.TCGETS)
	return err == nil
}

func paint(code, s string) string {
	if !color {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

func msg(format string, a ...any) {
	fmt.Printf("%s %s\n", paint("1;34", "::"), paint("1", fmt.Sprintf(format, a...)))
}

func errorf(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "%s %s\n", paint("1;31", "error:"), fmt.Sprintf(format, a...))
}

func label(name, value string) {
	fmt.Printf("%s %s\n", paint("1", fmt.Sprintf("%-10s", name)), value)
}

type prompter struct{ r *bufio.Reader }

// ask reads one answer; it is "" at the end of input, which every question takes as its default.
func (p prompter) ask(q string) string {
	fmt.Print(q)
	s, _ := p.r.ReadString('\n')
	return strings.TrimSpace(s)
}

// secret reads an answer without showing it when stdin is a terminal.
func (p prompter) secret(q string) string {
	fmt.Print(q)
	fd := int(os.Stdin.Fd())
	if old, err := unix.IoctlGetTermios(fd, unix.TCGETS); err == nil {
		hidden := *old
		hidden.Lflag &^= unix.ECHO
		unix.IoctlSetTermios(fd, unix.TCSETS, &hidden)
		// Ctrl-C must not leave the terminal without echo
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, os.Interrupt, syscall.SIGTERM, syscall.SIGQUIT, syscall.SIGHUP)
		done := make(chan struct{})
		go func() {
			select {
			case <-sig:
				unix.IoctlSetTermios(fd, unix.TCSETS, old)
				fmt.Println()
				os.Exit(130)
			case <-done:
			}
		}()
		defer func() {
			close(done)
			signal.Stop(sig)
			unix.IoctlSetTermios(fd, unix.TCSETS, old)
		}()
	}
	s, _ := p.r.ReadString('\n')
	fmt.Println()
	return strings.TrimRight(s, "\r\n")
}

// yesNo asks a [Y/n] question, or [y/N] when def is false.
func (p prompter) yesNo(q string, def bool) bool {
	hint := "[Y/n]"
	if !def {
		hint = "[y/N]"
	}
	switch strings.ToLower(p.ask(paint("1;34", "::") + " " + paint("1", q+" "+hint) + " ")) {
	case "":
		return def
	case "y", "yes":
		return true
	}
	return false
}

// quietRun runs a command quietly and returns its output as the error when it fails.
func quietRun(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		if s := strings.TrimSpace(string(out)); s != "" {
			return errors.New(s)
		}
		return err
	}
	return nil
}

type menuItem struct {
	key, text string
	panel     bool // only on a panel, not on a node
	systemd   bool // not in Docker, where docker stop, docker logs and docker rm do these
}

var menuItems = []menuItem{
	{"1", "Show the panel address and username", true, false},
	{"2", "Change the username and password", true, false},
	{"3", "Change the panel port", true, false},
	{"4", "Change the panel path", true, false},
	{"5", "Turn two-factor sign-in off", true, false},
	{"6", "Restart", false, false},
	{"7", "Stop", false, true},
	{"8", "Show the log", false, true},
	{"9", "Uninstall", false, true},
	{"0", "Exit", false, false},
}

// restartService restarts DNS-UI: systemctl on a server, a SIGHUP to the running process in a
// container (it exits 3 and Docker's restart policy starts it again).
func restartService() error {
	if !version.Docker() {
		return quietRun("systemctl", "restart", "dns-ui")
	}
	pid := runPID()
	if pid == 0 {
		return errors.New("DNS-UI is not running in this container")
	}
	return syscall.Kill(pid, syscall.SIGHUP)
}

// runPID finds the `dns-ui run` process (PID 1 in the image).
func runPID() int {
	ents, _ := os.ReadDir("/proc")
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid == os.Getpid() {
			continue
		}
		b, err := os.ReadFile("/proc/" + e.Name() + "/cmdline")
		if err != nil {
			continue
		}
		if a := strings.Split(string(b), "\x00"); len(a) >= 2 && filepath.Base(a[0]) == "dns-ui" && a[1] == "run" {
			return pid
		}
	}
	return 0
}

func menu() {
	if os.Geteuid() != 0 && os.Getenv("DNS_UI_DIR") == "" {
		errorf("run dns-ui as root")
		os.Exit(1)
	}
	p := prompter{bufio.NewReader(os.Stdin)}
	for {
		isNode := node.IsJoined(dataDir())
		role := "panel"
		if isNode {
			role = "node"
		}
		state := "Docker"
		if !version.Docker() {
			out, _ := exec.Command("systemctl", "is-active", "dns-ui").Output()
			state = strings.TrimSpace(string(out))
			if state == "" {
				state = "unknown"
			}
		}
		fmt.Println()
		msg("DNS-UI %s (%s, %s)", version.Version, role, state)
		valid := map[string]bool{}
		for _, it := range menuItems {
			if (it.panel && isNode) || (it.systemd && version.Docker()) {
				continue
			}
			valid[it.key] = true
			fmt.Printf("   %s) %s\n", it.key, it.text)
		}
		fmt.Println()
		if version.Docker() {
			fmt.Println("   For the rest use docker stop, docker logs and docker rm on the server.")
			fmt.Println()
		}
		c := p.ask("Enter a number (default=0): ")
		if c == "" {
			c = "0"
		}
		if !valid[c] {
			errorf("invalid value: %s", c)
			continue
		}
		if c == "0" {
			return
		}
		fmt.Println()
		var err error
		switch c {
		case "1":
			err = showAddress()
		case "2":
			err = changeSignIn(p)
		case "3":
			err = changePort(p)
		case "4":
			err = changePath(p)
		case "5":
			err = resetTwoFactor(p)
		case "6":
			msg("Restarting DNS-UI...")
			err = restartService()
		case "7":
			if p.yesNo("Stop DNS-UI? It stops answering DNS until a restart.", true) {
				msg("Stopping DNS-UI...")
				err = quietRun("systemctl", "stop", "dns-ui")
			}
		case "8":
			sh("journalctl", "-u", "dns-ui", "-n", "100", "--no-pager")
		case "9":
			dir := dataDir()
			if !looksLikeData(dir) {
				errorf("%s does not look like DNS-UI's data folder, so it is not removed", dir)
				break
			}
			if p.yesNo("Remove DNS-UI and all its data in "+dir+"?", false) {
				uninstall(dir)
				return
			}
		}
		if err != nil {
			errorf("%v", err)
		}
	}
}

func sh(name string, args ...string) {
	c := exec.Command(name, args...)
	c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
	c.Run()
}

func showAddress() error {
	db, err := openDB()
	if err != nil {
		return err
	}
	defer db.Close()
	label("Panel:", panelURI(db))
	if a, err := db.FirstAdmin(); err == nil {
		label("Username:", a.Username)
	}
	label("Password:", "stored hashed, change it with 2")
	return nil
}

func changeSignIn(p prompter) error {
	db, err := openDB()
	if err != nil {
		return err
	}
	cur := ""
	if a, err := db.FirstAdmin(); err == nil {
		cur = a.Username
	}
	db.Close()
	q := "Enter a username: "
	if cur != "" {
		q = "Enter a new username (default=" + cur + "): "
	}
	user := p.ask(q)
	if user == "" {
		user = cur
	}
	if user == "" || strings.ContainsAny(user, " \t") {
		return errors.New("the username cannot be empty or have spaces")
	}
	for {
		pass := p.secret("Enter a new password (8 characters or more): ")
		if pass == "" {
			fmt.Println("Nothing changed.")
			return nil
		}
		if err := store.PasswordOK(pass); err != nil {
			errorf("%v", err)
			continue
		}
		if p.secret("Enter the password again: ") != pass {
			errorf("the passwords do not match")
			continue
		}
		return setting([]string{"--username", user, "--password", pass})
	}
}

// saveGeneral changes the panel settings, then restarts DNS-UI and shows the new address.
func saveGeneral(change func(*config.General)) error {
	db, err := openDB()
	if err != nil {
		return err
	}
	gen, rev, err := config.ReadGeneralRevision(db)
	if err == nil {
		change(&gen)
		_, err = db.PutVersionedJSON(config.KeyGeneral, gen, rev)
	}
	db.Close()
	if err != nil {
		return err
	}
	msg("Restarting DNS-UI...")
	if err := restartService(); err != nil {
		return err
	}
	time.Sleep(time.Second) // let it open the new address
	return showAddress()
}

func changePort(p prompter) error {
	db, err := openDB()
	if err != nil {
		return err
	}
	cur := config.LoadGeneral(db).Port
	db.Close()
	for {
		a := p.ask(fmt.Sprintf("Enter the panel port (default=%d): ", cur))
		n, err := strconv.Atoi(a)
		if a == "" || n == cur {
			fmt.Println("Nothing changed.")
			return nil
		}
		if err != nil || n < 1 || n > 65535 {
			errorf("invalid port: %s", a)
			continue
		}
		ln, err := net.Listen("tcp", ":"+strconv.Itoa(n))
		if err != nil {
			errorf("port %d is in use", n)
			continue
		}
		ln.Close()
		return saveGeneral(func(g *config.General) { g.Port = n })
	}
}

func changePath(p prompter) error {
	for {
		a := p.ask("Enter the panel path, like /secret/ (default=random): ")
		if a == "" {
			a = "/" + store.RandomAlnum(12) + "/"
		}
		if !strings.HasPrefix(a, "/") {
			a = "/" + a
		}
		if !strings.HasSuffix(a, "/") {
			a += "/"
		}
		if !config.ValidPath(a) {
			errorf("use letters, digits and . _ ~ - / only")
			continue
		}
		return saveGeneral(func(g *config.General) { g.Path = a })
	}
}

func resetTwoFactor(p prompter) error {
	if !p.yesNo("Turn two-factor sign-in off?", true) {
		return nil
	}
	return setting([]string{"--reset-2fa"})
}

// looksLikeData reports whether dir is DNS-UI's data folder, which uninstall deletes whole.
func looksLikeData(dir string) bool {
	if filepath.Clean(dir) == "/etc/dns-ui" {
		return true
	}
	for _, f := range []string{"pki/ca.crt", "database.env", "dns-ui.db", "node/node.json"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err == nil {
			return true
		}
	}
	return false
}

func uninstall(dir string) {
	msg("Removing DNS-UI...")
	var failed []string
	note := func(what string, err error) {
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			failed = append(failed, what+": "+err.Error())
		}
	}
	fmt.Println("(1/4) Stopping the service...")
	quietRun("systemctl", "disable", "--now", "dns-ui")
	fmt.Println("(2/4) Removing the systemd service...")
	note("service", os.Remove("/etc/systemd/system/dns-ui.service"))
	quietRun("systemctl", "daemon-reload")
	fmt.Println("(3/4) Removing the nftables rules...")
	quietRun("nft", "delete", "table", "ip", "dns-ui")
	fmt.Println("(4/4) Deleting " + dir + " and the binary...")
	note(dir, os.RemoveAll(dir))
	bins := []string{"/usr/local/bin/dns-ui", "/usr/local/bin/dns-ui.new"}
	if exe, err := os.Executable(); err == nil {
		bins = append(bins, exe)
	}
	for _, b := range bins {
		note(b, os.Remove(b))
	}
	if len(failed) > 0 {
		for _, f := range failed {
			errorf("%s", f)
		}
		return
	}
	fmt.Println("DNS-UI is removed.")
}
