//go:build linux && !android

package nft

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/Asutorufa/yuhaiin/pkg/contract/sysnet"
	"github.com/Asutorufa/yuhaiin/pkg/sysnet/policy"
	"github.com/Asutorufa/yuhaiin/pkg/sysnet/protection"
)

func defaultPrivate() []netip.Prefix { return policy.PrivateNetworks() }

// MaxSetEntries bounds the addresses returned per set.
const MaxSetEntries = 2000

// Snapshot reads, without changing anything, every base chain of the system
// (in evaluation order per hook, Yuhaiin's marked), Yuhaiin's table with its
// rule counters and sets, and the boot unit. plan, the policy Yuhaiin last
// compiled, supplies the rule text when it matches what is loaded.
func Snapshot(ctx context.Context, plan Plan) sysnet.ProtectionRules {
	out := sysnet.ProtectionRules{Backend: "nftables", ReadAt: time.Now().Unix(), Rulesets: []sysnet.ProtectionRuleset{}, Main: []sysnet.ProtectionMainRule{}}
	chains, err := Chains()
	if err != nil {
		out.Errors = append(out.Errors, err.Error())
	}
	for _, c := range chains {
		text := fmt.Sprintf("%s %s %s: hook %s priority %d", c.Family, c.Table, c.Name, c.Hook, c.Priority)
		if c.Policy != "" {
			text += " policy " + c.Policy
		}
		out.Main = append(out.Main, sysnet.ProtectionMainRule{Kind: "chain", Text: text, Yuhaiin: c.Yuhaiin})
	}
	in := Inspect()
	if in.Err != nil {
		out.Errors = append(out.Errors, in.Err.Error())
	}
	set := sysnet.ProtectionRuleset{Name: "inet " + Table, Purpose: "protection", Rules: []sysnet.ProtectionRule{}}
	matches := plan.ID != "" && LoadedID(labels(in)) == plan.ID && len(plan.Rules) == len(in.Rules)
	for i, r := range in.Rules {
		text := fmt.Sprintf("comment %q", r.Label)
		if matches {
			text = plan.Rules[i].String()
		}
		set.Rules = append(set.Rules, sysnet.ProtectionRule{Text: text, Label: r.Label, Category: Category(r.Label), Counters: true, Packets: r.Packets, Bytes: r.Bytes})
	}
	for _, s := range plan.Sets {
		entries, ok := in.Sets[s.Name]
		if !ok {
			continue
		}
		t := sysnet.ProtectionRuleTable{Name: s.Name, Count: len(entries), Entries: entries}
		if len(entries) > MaxSetEntries {
			t.Entries, t.Truncated = entries[:MaxSetEntries], true
		}
		set.Tables = append(set.Tables, t)
	}
	out.Rulesets = append(out.Rulesets, set)

	out.Config.Path = UnitPath
	if data, err := os.ReadFile(UnitPath); err == nil {
		out.Config.Registered = bootUnitEnabled(ctx)
		out.Config.Lines = []sysnet.ProtectionConfigLine{}
		for i, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(line, "ExecStart=") || strings.HasPrefix(line, "Before=") || strings.HasPrefix(line, "WantedBy=") {
				out.Config.Lines = append(out.Config.Lines, sysnet.ProtectionConfigLine{Number: i + 1, Text: line, Managed: true})
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		out.Config.Error = err.Error()
	} else {
		out.Config.Lines = []sysnet.ProtectionConfigLine{}
	}

	var raw strings.Builder
	if nft, err := exec.LookPath("nft"); err == nil {
		// Read-only listings, for copying into bug reports.
		for _, args := range [][]string{{"list", "table", "inet", Table}, {"list", "ruleset"}} {
			c, cancel := context.WithTimeout(ctx, 10*time.Second)
			text, _ := exec.CommandContext(c, nft, args...).CombinedOutput()
			cancel()
			fmt.Fprintf(&raw, "### nft %s\n%s\n", strings.Join(args, " "), strings.TrimRight(string(text), "\n"))
		}
	} else {
		raw.WriteString("### inet " + Table + " (nft is not installed; rendered by Yuhaiin)\n" + plan.Text())
	}
	out.Raw = raw.String()
	out.Available = in.Known || err == nil
	if !out.Available {
		out.Reason = "nftables could not be read"
		if os.Geteuid() != 0 {
			out.Reason += "; Yuhaiin is not running as root"
		}
	}
	return out
}

// Recover removes Network Protection without the Yuhaiin core: the disabled
// state is saved first, then the boot unit is disabled and the table
// removed, and both are checked again.
func Recover(ctx context.Context) protection.RecoveryReport {
	var report protection.RecoveryReport
	if os.Geteuid() != 0 {
		report.Add("administrator rights", protection.ErrNotRoot, "")
		return report
	}
	report.Add("administrator rights", nil, "running as root")
	return protection.Recovery{
		Store: store,
		Loaded: func() (int, error) {
			in := Inspect()
			if !in.Known {
				return 0, errors.Join(errors.New("cannot read nftables"), in.Err)
			}
			if in.Exists {
				return 1, nil
			}
			return 0, nil
		},
		StopBoot: func(ctx context.Context) error { return setBootUnit(ctx, false) }, BootUnit: UnitName,
		Remove: Remove, Removed: "only the inet " + Table + " table was deleted",
	}.Run(ctx, report)
}
