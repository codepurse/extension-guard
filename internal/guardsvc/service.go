// Package guardsvc hosts Ward as a long-running service and its
// watchdog companion. The service applies the force-install policy on start,
// re-applies it on registry tamper (via the watcher) and on a backstop timer,
// and spawns a watchdog process. The watchdog re-asserts service recovery,
// restarts the service if it is stopped or disabled, and re-installs it if the
// service entry is deleted - so stopping or killing the guard does not stick.
package guardsvc

import (
	"context"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/kardianos/service"

	"github.com/codepurse/extension-guard/internal/activity"
	"github.com/codepurse/extension-guard/internal/buildinfo"
	"github.com/codepurse/extension-guard/internal/enforce"
	"github.com/codepurse/extension-guard/internal/policy"
	"github.com/codepurse/extension-guard/internal/scm"
	"github.com/codepurse/extension-guard/internal/updater"
	"github.com/codepurse/extension-guard/internal/watcher"
)

const (
	// ServiceName is the SCM service name; the watchdog references it too.
	ServiceName = "ExtensionGuard"

	backstop = 30 * time.Second
	// pauseTick is how often the service checks whether a pause has run out. It
	// compares a stored deadline and does no registry work, so it can run far more
	// often than the backstop - and being late to *resume* is a gap somebody could
	// walk through.
	pauseTick = 5 * time.Second
	// reasonRegistryChange is the reapply reason the registry watcher passes. It is
	// named because recordPolicyTamper keys off it, and a typo in either place
	// would silently stop tamper being recorded.
	reasonRegistryChange = "registry change"
	// tamperThrottle is how often the same kind of tamper is written to the
	// activity log. Something rewriting a policy key in a loop should show up as
	// happening, not as a thousand identical lines.
	tamperThrottle = 1 * time.Minute

	watchdogInterval = 5 * time.Second
	watchdogRespawn  = 2 * time.Second
	watchdogMutex    = `Local\ExtensionGuardWatchdog`

	// updateCheckInterval is how often the service polls GitHub for a newer
	// release; updateStartupDelay staggers the first check so it doesn't race
	// service startup. updateCheckTimeout bounds a single check.
	updateCheckInterval = 6 * time.Hour
	updateStartupDelay  = 2 * time.Minute
	updateCheckTimeout  = 30 * time.Second
)

type program struct {
	cfg         policy.Config
	configPath  string
	logger      service.Logger
	quit        chan struct{}
	stopOnce    sync.Once
	interactive bool

	w   *watcher.Watcher
	mu  sync.Mutex
	dog *exec.Cmd

	// applyMu serializes reapply and guards cfg. Two goroutines reach it - the
	// main loop and the registry watcher's callback - and two concurrent applies
	// would race each other writing the same policy keys.
	applyMu sync.Mutex
	// enforcers is the set the service drives, and pausedAt reads the pause
	// state. Both are fields rather than direct calls to enforce.Default and
	// scm.Paused so the loop can be tested at all: those two reach the real
	// registry and the real browser policy, which is not something a test may
	// touch, and between them they decide everything reapply does.
	enforcers  enforce.Set
	pausedAt   func() scm.PauseState
	loadConfig func(string) (policy.Config, policy.Trust, error)
	// paused latches whether the last cycle found protection paused, so the
	// transitions either side of a pause happen exactly once: enforcement is lifted
	// when one starts, and re-applied when one ends. Without it the service would
	// rewrite the same registry keys every thirty seconds for the whole pause.
	paused bool
}

// New builds the service. configPath is embedded into the service's launch
// arguments so the Service Control Manager passes it back to `guard run` - a
// service's working directory is System32, so the config can't be located by
// walking up the tree. Flags precede the subcommand because Go's flag parser
// stops at the first non-flag argument.
func New(cfg policy.Config, configPath string) (service.Service, error) {
	prg := &program{
		cfg:        cfg,
		configPath: configPath,
		quit:       make(chan struct{}),
		enforcers:  enforce.Default(),
		pausedAt:   scm.Paused,
		loadConfig: policy.LoadTrusted,
	}
	conf := &service.Config{
		Name:        ServiceName,
		DisplayName: "Ward",
		Description: "Blocks the configured apps, sites and browser extensions, enforces schedules and daily limits, and re-applies the policy if it is tampered with.",
		Arguments:   []string{"-config", configPath, "run"},
		// systemd: auto-restart the daemon if it dies. Ignored on Windows, where
		// SCM recovery actions are configured separately by scm.Harden.
		//
		// launchd: KeepAlive is the same promise, and RunAtLoad is what starts the
		// daemon at boot rather than on first demand - which matters more here than
		// anywhere, because a restart is exactly when macOS clears the managed
		// preferences the Chromium lock lives in (see policy_darwin.go). Each
		// platform reads its own keys and ignores the rest.
		Option: service.KeyValue{"Restart": "always", "KeepAlive": true, "RunAtLoad": true},
	}
	s, err := service.New(prg, conf)
	if err != nil {
		return nil, err
	}
	logger, err := s.Logger(nil)
	if err != nil {
		return nil, err
	}
	prg.logger = logger
	prg.interactive = service.Interactive()
	return s, nil
}

// RunWatchdog is the watchdog companion loop. A single instance runs at a time;
// it exits when the disabled sentinel is set.
func RunWatchdog(cfg policy.Config, configPath string) error {
	log.SetPrefix("watchdog: ")
	if !scm.AcquireSingleton(watchdogMutex) {
		log.Println("another watchdog is already running; exiting")
		return nil
	}
	for {
		if scm.IsDisabled() {
			log.Println("guard disabled by an authorized uninstall; watchdog exiting")
			return nil
		}
		if scm.IsUpdating() {
			// An update is swapping the binaries and restarting the service. Stand
			// down and exit so we neither fight the restart nor keep an old-binary
			// watchdog alive: releasing the singleton lets the freshly started
			// service spawn a watchdog from the updated binary.
			log.Println("update in progress; watchdog standing down")
			return nil
		}
		if scm.Exists(ServiceName) {
			if err := scm.Harden(ServiceName); err != nil {
				log.Printf("re-harden: %v", err)
			}
			if action, err := scm.EnsureRunning(ServiceName); err != nil {
				log.Printf("ensure running: %v", err)
			} else if action != "ok" {
				log.Printf("service %s", action)
			}
		} else {
			log.Println("service entry missing; re-installing")
			if err := install(cfg, configPath); err != nil {
				log.Printf("re-install: %v", err)
			}
		}
		time.Sleep(watchdogInterval)
	}
}

// Start initializes service logging and starts background enforcement.
func (p *program) Start(_ service.Service) error {
	p.logger.Info("Ward starting")
	// The service runs as SYSTEM, which makes it the right - and normally the
	// first - place to create the activity log and stamp its permissions. Nothing
	// unprivileged may create it, so until this has run the window and the
	// refused-launch handler have nowhere to append. See internal/activity.
	if err := activity.Provision(); err != nil {
		p.logger.Warningf("activity log unavailable: %v", err)
	}
	// The usage ledger is created here for the same reasons and by the same
	// reasoning as the log above: SYSTEM is the right owner, nothing unprivileged
	// may create it, and the service is normally the first thing to run.
	go p.loop()
	return nil
}

// Stop closes the service once and stops any watcher registered at shutdown.
func (p *program) Stop(_ service.Service) error {
	p.stopOnce.Do(func() {
		p.logger.Info("Ward stopping")
		activity.Record(activity.Event{Kind: activity.ServiceStopped})
		close(p.quit)
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.w != nil {
			p.w.Stop()
		}
		// The interactive watchdog must not outlive the debug process.
		if p.interactive && p.dog != nil && p.dog.Process != nil {
			_ = p.dog.Process.Kill()
		}
	})
	return nil
}

// startWatcher registers the watcher unless the service is stopping.
func (p *program) startWatcher(w *watcher.Watcher) {
	p.mu.Lock()
	defer p.mu.Unlock()
	select {
	case <-p.quit:
		w.Stop()
		return
	default:
		p.w = w
	}
	go func() {
		if err := w.Run(func() { p.reapply(reasonRegistryChange) }); err != nil {
			p.logger.Errorf("watcher stopped: %v", err)
		}
	}()
}

// loop performs startup reconciliation and runs the background timers.
func (p *program) loop() {
	// A running service means any update handoff is complete: clear a stale
	// "updating" flag (in case an updater died mid-swap) and remove leftover
	// ".old" binaries the reboot-delete may not have reached.
	_ = scm.SetUpdating(false)
	if exe, err := os.Executable(); err == nil {
		updater.CleanupOld(filepath.Dir(exe))
	}

	// Before the first apply, so a corrected store id is enforced on this start
	// rather than the next one.
	p.adoptCatalog()

	p.reapply("startup")

	if w, err := watcher.New(); err != nil {
		p.logger.Errorf("watcher init failed, relying on periodic re-apply: %v", err)
	} else {
		p.startWatcher(w)
	}

	if !scm.IsDisabled() && !scm.IsUpdating() {
		p.spawnWatchdog()
	}

	ticker := time.NewTicker(backstop)
	defer ticker.Stop()
	pauseTicker := time.NewTicker(pauseTick)
	defer pauseTicker.Stop()
	updateTicker := time.NewTicker(updateCheckInterval)
	defer updateTicker.Stop()
	firstUpdate := time.NewTimer(updateStartupDelay)
	defer firstUpdate.Stop()
	for {
		select {
		case <-p.quit:
			return
		case <-ticker.C:
			p.reapply("periodic")
		case <-pauseTicker.C:
			// A pause that has just run out has to put protection back promptly, and
			// waiting for the 30s backstop would be thirty seconds of a pause the user
			// was told had ended.
			p.checkPause()
		case <-updateTicker.C:
			p.checkForUpdate()
		}
	}
}

// checkForUpdate polls GitHub for a newer release and reacts per the configured
// AutoUpdate mode: "off" skips the check, "notify" logs availability, and
// "apply" launches `guard update` in a separate process to perform the
// cooperative swap (it must outlive this service, which it stops and restarts).
// Dev builds never auto-apply.
func (p *program) checkForUpdate() {
	mode := p.updateMode()
	if mode == policy.UpdateOff {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), updateCheckTimeout)
	defer cancel()
	rel, err := updater.CheckLatest(ctx)
	if err != nil {
		p.logger.Infof("update check failed: %v", err)
		return
	}
	if !rel.Newer(buildinfo.Version) {
		return
	}
	if mode != policy.UpdateApply || buildinfo.Version == "dev" {
		p.logger.Infof("update available: %s (running %s); auto-apply off (mode=%q)", rel.Version, buildinfo.Version, mode)
		return
	}
	exe, err := os.Executable()
	if err != nil {
		p.logger.Errorf("update: locate executable: %v", err)
		return
	}
	p.logger.Infof("applying update %s -> %s", buildinfo.Version, rel.Version)
	cmd := exec.Command(exe, "-config", p.configPath, "update")
	if err := cmd.Start(); err != nil {
		p.logger.Errorf("update: launch updater: %v", err)
		return
	}
	// Detach: the updater stops this service shortly, so we must not wait on it.
	_ = cmd.Process.Release()
}

// spawnWatchdog launches the watchdog child and respawns it if it exits while
// the service is still running and not disabled.
func (p *program) spawnWatchdog() {
	exe, err := os.Executable()
	if err != nil {
		p.logger.Errorf("locate executable for watchdog: %v", err)
		return
	}
	cmd := exec.Command(exe, "-config", p.configPath, "watchdog")
	p.mu.Lock()
	select {
	case <-p.quit:
		p.mu.Unlock()
		return
	default:
	}
	if err := cmd.Start(); err != nil {
		p.mu.Unlock()
		p.logger.Errorf("start watchdog: %v", err)
		return
	}
	p.dog = cmd
	p.mu.Unlock()

	go func() {
		_ = cmd.Wait()
		select {
		case <-p.quit:
			return // service stopping; do not respawn
		default:
		}
		if scm.IsDisabled() || scm.IsUpdating() {
			return // authorized teardown or in-progress update; leave it down
		}
		select {
		case <-p.quit:
		case <-time.After(watchdogRespawn):
			p.spawnWatchdog()
		}
	}()
}

// adoptCatalog brings the config's per-browser store ids up to date from the
// catalog compiled into this binary, once per service start.
//
// This is what makes a corrected id reach a machine that already has a config.
// None of the other three paths carry it: the installer lays the template down
// with onlyifdoesntexist and so keeps the config it finds, `select` runs on
// first install only, and the in-app updater ships the binaries and nothing
// else. Without this, the machines with the right ids are only the ones
// installed after the fix. See policy.AdoptCatalog for the narrow set of things
// it will touch - and, more to the point, everything it will not.
//
// It belongs to the service and nowhere else. This is the one path that runs as
// SYSTEM on every start, so it is the only one that can record the trusted copy;
// and a reader doing it would walk into the trap policy.LoadEnforced documents,
// where defaultConfigPath resolves to whatever extension-ids.json happens to be
// above the working directory and the write lands in somebody's repository.
//
// p.cfg is left alone: reapply reloads through LoadTrusted immediately after
// this returns and picks the committed config up on its own. Setting it here as
// well would give the same value two writers.
//
// Every failure is logged and otherwise ignored. Enforcing the ids we already
// have beats enforcing nothing, and the next start tries again.
func (p *program) adoptCatalog() {
	cat, err := policy.EmbeddedCatalog()
	if err != nil {
		p.logger.Errorf("read the built-in store catalog: %v", err)
		return
	}
	cfg, _, err := p.loadConfig(p.configPath)
	if err != nil {
		p.logger.Errorf("load the config before adopting the store catalog: %v", err)
		return
	}
	updated, changes := cfg.AdoptCatalog(cat)
	if len(changes) == 0 {
		return
	}
	if err := policy.Commit(updated, p.configPath); err != nil {
		p.logger.Errorf("record the corrected store ids: %v", err)
		return
	}
	for _, c := range changes {
		p.logger.Infof("store catalog: %s", c)
	}
	// The version is the Target because it answers the question the line raises:
	// a reader who sees their ids change wants to know what changed them.
	activity.Record(activity.Event{
		Kind:   activity.CatalogAdopted,
		Target: buildinfo.Version,
		Detail: strings.Join(changes, "; "),
	})
}

// updateMode returns the current update setting under the config lock.
func (p *program) updateMode() string {
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	return p.cfg.UpdateMode()
}
