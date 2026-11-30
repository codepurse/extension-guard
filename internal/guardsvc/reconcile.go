package guardsvc

import (
	"fmt"
	"time"

	"github.com/codepurse/extension-guard/internal/activity"
	"github.com/codepurse/extension-guard/internal/enforce"
	"github.com/codepurse/extension-guard/internal/policy"
	"github.com/codepurse/extension-guard/internal/scm"
)

// reapply writes the policy and logs only when it actually fixed something (the
// locked-browser count changed), keeping the log quiet in steady state.
//
// It reloads the config each cycle, so an authorized enable/disable takes effect
// without a restart. The reload goes through policy.LoadTrusted rather than
// reading the file directly: an unauthorized edit to extension-ids.json - the
// obvious way to switch enforcement off without knowing the password - loses to
// the trusted copy and gets rewritten, the same way registry tamper loses to the
// policy we re-apply below.
func (p *program) reapply(reason string) {
	p.applyMu.Lock()
	defer p.applyMu.Unlock()

	cfg, trust, err := p.loadConfig(p.configPath)
	if err != nil {
		p.logger.Errorf("load config (%s): %v", reason, err)
	} else {
		if trust == policy.TrustRepaired {
			p.logger.Warningf("config differed from the trusted copy; enforcing the trusted copy (%s)", reason)
			// Throttled: a process rewriting the file in a loop would otherwise fill
			// the record with the same line and bury everything around it. One entry
			// a minute is enough to show that it is happening.
			activity.RecordThrottled("tamper.config", tamperThrottle, activity.Event{
				Kind:   activity.TamperConfig,
				Detail: "noticed on the " + reason + " check",
			})
		}
		p.cfg = cfg
	}

	// A pause is a state the service holds, not a state it is absent for. Lift
	// everything once when one starts and then leave the machine alone: re-running
	// Remove on every cycle would rewrite the same keys for the length of the
	// pause, and would fight anything else that legitimately set them while
	// protection was off.
	if pause := p.pausedAt(); pause.Paused {
		if !p.paused {
			if err := p.enforcers.Remove(p.cfg); err != nil {
				p.logger.Errorf("lift protection for the pause (%s): %v", reason, err)
				return
			}
			p.paused = true
			p.logger.Infof("protection paused (%s)", pauseSummary(pause))
		}
		return
	}
	if p.paused {
		// The pause ended - either somebody resumed it, or its deadline passed and
		// scm.Paused now reads as not paused all by itself. Fall through and apply.
		p.paused = false
		p.logger.Info("pause over; re-applying protection")
	}

	active := p.cfg
	set := p.enforcers
	before := enforce.EnforcedCount(set.Verify(active))
	if err := set.Apply(active); err != nil {
		p.logger.Errorf("apply (%s): %v", reason, err)
		return
	}
	if after := enforce.EnforcedCount(set.Verify(active)); after != before {
		p.logger.Infof("re-applied after %s: enforced %d -> %d", reason, before, after)
		p.recordPolicyTamper(reason, before, after)
	}
}

// recordPolicyTamper notes in the activity log that enforcement had drifted and
// was put back.
//
// Only the watcher's reason qualifies, and only an increase. The other reasons
// reach this code path for innocent reasons - startup goes from nothing to
// everything, and a schedule boundary legitimately changes how much is enforced -
// so recording those would put "protection was tampered with" in the record on
// days nobody touched anything. A line that serious has to mean it, so this
// reports the one case where something outside the guard demonstrably changed a
// policy key that the guard then corrected. A re-apply triggered by the guard's
// own write is excluded for free: nothing had drifted, so the count is unchanged.
func (p *program) recordPolicyTamper(reason string, before, after int) {
	if !isCorrectedTamper(reason, before, after) {
		return
	}
	activity.RecordThrottled("tamper.policy", tamperThrottle, activity.Event{
		Kind:   activity.TamperPolicy,
		Detail: fmt.Sprintf("a policy key had been changed; enforcement went from %d back to %d", before, after),
	})
}

// isCorrectedTamper is the rule recordPolicyTamper applies, split out so it can
// be pinned by a test: it decides whether a line saying protection was tampered
// with appears in somebody's record, and getting it wrong in either direction is
// worse than most bugs here - a false one is an accusation, a missed one is the
// event the log exists for.
func isCorrectedTamper(reason string, before, after int) bool {
	return reason == reasonRegistryChange && after > before
}

// checkPause resumes enforcement promptly when an active pause expires.
func (p *program) checkPause() {
	p.applyMu.Lock()
	ended := p.paused && !p.pausedAt().Paused
	p.applyMu.Unlock()
	if !ended {
		return
	}
	activity.Record(activity.Event{
		Kind:   activity.ProtectionResumed,
		Detail: "the pause ran out",
	})
	p.reapply("pause ended")
}

// pauseSummary describes a pause for the service log.
func pauseSummary(p scm.PauseState) string {
	if p.Indefinite() {
		return "until it is turned back on"
	}
	return "until " + p.Until.Local().Format(time.RFC1123)
}
