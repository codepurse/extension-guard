package guardsvc

import (
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/kardianos/service"

	"github.com/codepurse/extension-guard/internal/enforce"
	"github.com/codepurse/extension-guard/internal/policy"
	"github.com/codepurse/extension-guard/internal/scm"
	"github.com/codepurse/extension-guard/internal/watcher"
)

// recordedPolicy models an enforcer for lifecycle tests without system writes.
type recordedPolicy struct {
	applied, removed    int
	active              bool
	applyErr, removeErr error
	last                policy.Config
}

func (*recordedPolicy) Name() string { return "test policy" }
func (r *recordedPolicy) Apply(cfg policy.Config) error {
	r.applied++
	r.last = cfg
	if r.applyErr != nil {
		return r.applyErr
	}
	r.active = true
	return nil
}
func (r *recordedPolicy) Verify(policy.Config) []enforce.Status {
	return []enforce.Status{{Enforced: r.active}}
}
func (r *recordedPolicy) Remove(policy.Config) error {
	r.removed++
	if r.removeErr != nil {
		return r.removeErr
	}
	r.active = false
	return nil
}

// TestServiceRetriesFailedPauseAndResumesOnExpiry pins the safety transitions.
func TestServiceRetriesFailedPauseAndResumesOnExpiry(t *testing.T) {
	var pause scm.PauseState
	config := policy.Config{Extensions: []policy.Extension{{Name: "locked"}}}
	r := &recordedPolicy{}
	p := &program{
		logger:   service.ConsoleLogger,
		pausedAt: func() scm.PauseState { return pause },
		loadConfig: func(string) (policy.Config, policy.Trust, error) {
			return config, policy.TrustOK, nil
		},
		enforcers: enforce.Set{r},
	}
	p.reapply("startup")
	if !r.active || r.applied != 1 {
		t.Fatal("startup did not enforce")
	}
	pause = scm.PauseState{Paused: true, Until: time.Now().Add(time.Minute)}
	r.removeErr = errors.New("temporary write failure")
	p.reapply("pause")
	if !r.active || p.paused || r.removed != 1 {
		t.Fatal("failed removal latched a successful pause")
	}
	r.removeErr = nil
	p.reapply("retry")
	p.reapply("while paused")
	if r.active || !p.paused || r.removed != 2 || r.applied != 1 {
		t.Fatal("successful pause did not hold without repeated policy edits")
	}
	p.checkPause()
	if r.active {
		t.Fatal("service resumed before the pause expired")
	}
	pause = scm.PauseState{}
	p.checkPause()
	if !r.active || p.paused || r.applied != 2 {
		t.Fatal("expiry did not restore enforcement")
	}
}

// TestServiceEnforcesLastGoodConfigDuringReadFailure covers daemon recovery.
func TestServiceEnforcesLastGoodConfigDuringReadFailure(t *testing.T) {
	config := policy.Config{Extensions: []policy.Extension{{Name: "locked"}}}
	r := &recordedPolicy{applyErr: errors.New("temporary apply failure")}
	p := &program{
		cfg:      config,
		logger:   service.ConsoleLogger,
		pausedAt: func() scm.PauseState { return scm.PauseState{} },
		loadConfig: func(string) (policy.Config, policy.Trust, error) {
			return policy.Config{}, policy.TrustOK, errors.New("config unavailable")
		},
		enforcers: enforce.Set{r},
	}
	p.reapply("periodic")
	r.applyErr = nil
	p.reapply(reasonRegistryChange)
	if !r.active || r.applied != 2 || !r.last.AnyEnabled() {
		t.Fatal("service did not recover with the last valid config")
	}
}

// TestStopIsIdempotent rejects a late watcher and multiple shutdown requests.
func TestStopIsIdempotent(t *testing.T) {
	p := &program{quit: make(chan struct{}), logger: service.ConsoleLogger}
	if err := p.Stop(nil); err != nil {
		t.Fatal(err)
	}
	if err := p.Stop(nil); err != nil {
		t.Fatal(err)
	}
	if w, err := watcher.New(); err == nil {
		p.startWatcher(w)
		if p.w != nil {
			t.Fatal("registered a watcher after shutdown")
		}
	}
}

// isolatedLifecycle replaces launchd or SCM operations with a recording stub.
func isolatedLifecycle(t *testing.T) *[]string {
	t.Helper()
	oldNew, oldExists, oldRunning, oldHarden := newService, serviceExists, serviceRunning, serviceHarden
	oldSet, oldResume, oldDisabled, oldEnsure := setDisabled, resumeState, isDisabled, ensureRunning
	oldControl, oldEnforcers := controlService, defaultEnforcers
	oldReplace, oldStop, oldCreate, oldPoll := replaceWait, stopWait, createWait, pollInterval
	t.Cleanup(func() {
		newService, serviceExists, serviceRunning, serviceHarden = oldNew, oldExists, oldRunning, oldHarden
		setDisabled, resumeState, isDisabled, ensureRunning = oldSet, oldResume, oldDisabled, oldEnsure
		controlService, defaultEnforcers = oldControl, oldEnforcers
		replaceWait, stopWait, createWait, pollInterval = oldReplace, oldStop, oldCreate, oldPoll
	})
	var calls []string
	newService = func(policy.Config, string) (service.Service, error) { return nil, nil }
	serviceExists = func(string) bool { return false }
	serviceRunning = func(string) bool { return false }
	serviceHarden = func(string) error { calls = append(calls, "harden"); return nil }
	setDisabled = func(v bool) error { calls = append(calls, fmt.Sprintf("disabled=%t", v)); return nil }
	resumeState = func() error { calls = append(calls, "clear pause"); return nil }
	isDisabled = func() bool { return false }
	ensureRunning = func(string) (string, error) { calls = append(calls, "ensure running"); return "ok", nil }
	controlService = func(_ service.Service, verb string) error { calls = append(calls, verb); return nil }
	defaultEnforcers = func() enforce.Set { return nil }
	replaceWait, stopWait, createWait, pollInterval = 0, 0, 0, 0
	return &calls
}

// TestServiceRegistrationOrdering covers a fresh install, replacement and recovery.
func TestServiceRegistrationOrdering(t *testing.T) {
	for _, tc := range []struct {
		name           string
		exists, resume bool
		want           []string
	}{
		{"fresh", false, false, []string{"disabled=false", "install", "harden", "start"}},
		{"replacement", true, false, []string{"disabled=true", "stop", "uninstall", "disabled=false", "install", "harden", "start"}},
		{"resume existing", true, true, []string{"clear pause", "ensure running"}},
		{"resume missing", false, true, []string{"clear pause", "disabled=false", "install", "harden", "start"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := isolatedLifecycle(t)
			serviceExists = func(string) bool { return tc.exists }
			run := Install
			if tc.resume {
				run = Resume
			}
			if err := run(policy.Config{}, "unused"); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(*calls, tc.want) {
				t.Fatalf("calls: %v, want %v", *calls, tc.want)
			}
		})
	}
}

// TestUninstallRefusesPartialTeardown separates failed and completed stages.
func TestUninstallRefusesPartialTeardown(t *testing.T) {
	for _, failure := range []string{"state", "registration", "policy", "none", "already absent"} {
		t.Run(failure, func(t *testing.T) {
			calls := isolatedLifecycle(t)
			r := &recordedPolicy{}
			defaultEnforcers = func() enforce.Set { return enforce.Set{r} }
			serviceExists = func(string) bool { return failure != "already absent" }
			forced := errors.New("teardown failed")
			switch failure {
			case "state":
				setDisabled = func(bool) error { return forced }
			case "registration":
				controlService = func(_ service.Service, verb string) error {
					*calls = append(*calls, verb)
					if verb == "uninstall" {
						return forced
					}
					return nil
				}
			case "policy":
				r.removeErr = forced
			}
			err := Uninstall(policy.Config{}, "unused")
			wantError := failure != "none" && failure != "already absent"
			if (err != nil) != wantError {
				t.Fatalf("unexpected uninstall result: %v", err)
			}
			wantRemoval := failure != "state" && failure != "registration"
			if (r.removed == 1) != wantRemoval {
				t.Fatal("removed policy at the wrong teardown stage")
			}
			if failure == "state" && len(*calls) != 0 {
				t.Fatalf("changed launchd after state failure: %v", *calls)
			}
		})
	}
}

// TestServiceRegistrationErrors keeps failures visible and restores the sentinel.
func TestServiceRegistrationErrors(t *testing.T) {
	for _, stage := range []string{"new", "replace", "harden", "start", "retry"} {
		t.Run(stage, func(t *testing.T) {
			calls := isolatedLifecycle(t)
			stub := controlService
			injected := errors.New("injected service error")
			installCalls := 0
			switch stage {
			case "new":
				newService = func(policy.Config, string) (service.Service, error) { return nil, injected }
			case "replace":
				serviceExists = func(string) bool { return true }
			case "harden":
				serviceHarden = func(string) error { return injected }
			case "retry":
				createWait = time.Second
			}
			controlService = func(s service.Service, verb string) error {
				if err := stub(s, verb); err != nil {
					return err
				}
				if verb == "install" {
					installCalls++
					if stage == "retry" && installCalls == 1 {
						return injected
					}
				}
				if (stage == "replace" && verb == "uninstall") || (stage == "start" && verb == "start") {
					return injected
				}
				return nil
			}
			err := Install(policy.Config{}, "unused")
			if stage == "retry" {
				if err != nil || installCalls != 2 {
					t.Fatalf("retry did not recover: %d, %v", installCalls, err)
				}
			} else if !errors.Is(err, injected) {
				t.Fatalf("service failure was lost: %v", err)
			}
			if stage == "replace" && ((*calls)[0] != "disabled=true" || (*calls)[len(*calls)-1] != "disabled=false") {
				t.Fatalf("watchdog sentinel was not restored: %v", *calls)
			}
		})
	}
}
