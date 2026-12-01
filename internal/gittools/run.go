// Package gittools builds git command lines for the semantic tools and
// validates agent-supplied arguments for the run_git escape hatch.
package gittools

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/local/git-mcp-gateway/internal/config"
)

// allowlisted git subcommands for run_git. Everything else is rejected.
var allowlist = map[string]bool{
	"status": true, "diff": true, "log": true, "show": true,
	"branch": true, "tag": true, "remote": true,
	"add": true, "commit": true, "push": true, "pull": true, "fetch": true,
	"checkout": true, "switch": true, "restore": true,
	"merge": true, "rebase": true, "cherry-pick": true, "revert": true,
	"stash": true, "ls-files": true, "rev-parse": true, "shortlog": true,
	"describe": true, "blame": true, "grep": true, "reflog": true,
}

// forbidden argument fragments (exact token matches), enforced across all
// run_git invocations regardless of subcommand.
var forbiddenArgs = map[string]bool{
	"--force": true, "-f": true, "--hard": true, "--amend": true,
	"-D": true, "-d": true, "--delete": true, "--prune-empty": true,
	"--exec": true, "--upload-pack": true, "--receive-pack": true,
	"-c": true, "--config": true,
	"--discard-changes": true,
}

// remoteWriteSubcommands mutate the workspace's remote configuration and are
// never allowed through run_git (a prompt-injected agent must not be able to
// point origin at an attacker-controlled server).
var remoteWriteSubcommands = map[string]bool{
	"set-url": true, "add": true, "remove": true, "rm": true, "rename": true,
	"prune": true, "set-head": true, "set-branches": true,
}

// remoteURLRe matches a host that ends in an alphabetic top-level domain and
// is immediately followed by ":" or "/". This is the shape of an scp-like
// remote ("github.com:org/repo") or an authority ("github.com/org"), while
// ordinary refspecs ("HEAD:main", "v1.2:refs/heads/x") and dotted branch
// names without a TLD ("release.1/beta") never match.
var remoteURLRe = regexp.MustCompile(`^[A-Za-z0-9.-]+\.[A-Za-z]{2,}[:/]`)

// remoteIPRe matches an scp-like remote whose host is a bare IPv4 address
// ("10.0.0.5:repo"), which remoteURLRe (alphabetic TLD only) would miss.
var remoteIPRe = regexp.MustCompile(`^\d{1,3}(\.\d{1,3}){3}[:/]`)

// isRemoteURL reports whether a token looks like a git remote URL rather than
// a remote name, ref or refspec. Such tokens are refused on the network
// subcommands so run_git cannot point at an arbitrary repository.
func isRemoteURL(a string) bool {
	if strings.Contains(a, "://") {
		return true
	}
	if strings.Contains(a, "@") && strings.Contains(a, ":") {
		return true
	}
	return remoteURLRe.MatchString(a) || remoteIPRe.MatchString(a)
}

// CheckRunArgs validates an agent-supplied git invocation. Only known
// subcommands are allowed, dangerous flags are rejected everywhere, and
// force/delete-style refspecs are refused.
func CheckRunArgs(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("args must not be empty")
	}
	if args[0] != "git" {
		return fmt.Errorf("only git commands are allowed")
	}
	if len(args) < 2 {
		return fmt.Errorf("missing git subcommand")
	}
	sub := args[1]
	if strings.HasPrefix(sub, "-") {
		return fmt.Errorf("invalid git subcommand %q", sub)
	}
	if !allowlist[sub] {
		return fmt.Errorf("git subcommand %q is not allowed", sub)
	}
	sawStashSub := false
	for _, a := range args[2:] {
		if forbiddenArgs[a] {
			return fmt.Errorf("argument %q is not allowed", a)
		}
		// The exact-token deny above cannot catch `=`-suffixed forms of
		// exec-style options, so those are rejected by prefix.
		if strings.HasPrefix(a, "--upload-pack=") ||
			strings.HasPrefix(a, "--receive-pack=") ||
			strings.HasPrefix(a, "--exec=") {
			return fmt.Errorf("argument %q is not allowed", a)
		}
		switch sub {
		case "push":
			// force-push via flag or "+" refspec, and delete-style refspecs,
			// are never allowed through the escape hatch. --force-with-lease
			// is matched by prefix so "ref:expect" variants cannot slip by.
			if strings.HasPrefix(a, "+") || strings.HasPrefix(a, ":") {
				return fmt.Errorf("force/delete refspec %q is not allowed", a)
			}
			if strings.HasPrefix(a, "--force-with-lease") || a == "--mirror" || a == "--prune" {
				return fmt.Errorf("argument %q is not allowed", a)
			}
			if !strings.HasPrefix(a, "-") && isRemoteURL(a) {
				return fmt.Errorf("remote url %q is not allowed (origin only)", a)
			}
		case "fetch":
			// force-fetching ("+" refspec) rewrites local remote-tracking
			// refs; the plain fetch tools already cover the safe cases.
			if strings.HasPrefix(a, "+") {
				return fmt.Errorf("force refspec %q is not allowed", a)
			}
			if !strings.HasPrefix(a, "-") && isRemoteURL(a) {
				return fmt.Errorf("remote url %q is not allowed (origin only)", a)
			}
		case "pull":
			// fast-forward pull may only target the registered remote.
			if !strings.HasPrefix(a, "-") && isRemoteURL(a) {
				return fmt.Errorf("remote url %q is not allowed (origin only)", a)
			}
		case "grep":
			// -O / --open-files-in-pager spawn an external pager command,
			// which would be arbitrary code execution inside the container.
			if a == "-O" || strings.HasPrefix(a, "--open-files-in-pager") {
				return fmt.Errorf("argument %q is not allowed", a)
			}
		case "rebase":
			// -x / --exec run an arbitrary command after each commit.
			if a == "-x" {
				return fmt.Errorf("argument %q is not allowed", a)
			}
		case "remote":
			// keep git remote read-only: the first non-flag argument selects
			// the remote subcommand.
			if !strings.HasPrefix(a, "-") && remoteWriteSubcommands[a] {
				return fmt.Errorf("git remote %s is not allowed", a)
			}
		case "stash":
			// stash clear/drop destroy saved work unconditionally: never
			// allowed through the escape hatch.
			if !strings.HasPrefix(a, "-") && !sawStashSub {
				sawStashSub = true
				if a == "clear" || a == "drop" {
					return fmt.Errorf("git stash %s is not allowed", a)
				}
			}
		case "checkout", "restore", "switch":
			// Ref switches are always allowed. Whole-tree pathspec forms
			// ("--", ".", "./...", or ":<magic>") discard uncommitted
			// changes and are banned; individual file paths stay allowed so
			// agents can restore single files (e.g. "git restore --staged
			// src/x", which only unstages).
			if a == "--" || a == "." || strings.HasPrefix(a, "./") || strings.HasPrefix(a, ":") {
				return fmt.Errorf("pathspec %q is not allowed (ref switches only)", a)
			}
		}
	}
	return nil
}

// RequiredAction maps an allowlisted git invocation to the grant action it
// requires: write-style subcommands need push, network/workspace-mutating
// ones need clone, everything else is read. Used to re-check run_git against
// the caller's grant, since the tool itself is registered as read.
func RequiredAction(args []string) string {
	if len(args) < 2 {
		return config.ActionRead
	}
	switch args[1] {
	case "add", "commit", "push", "merge", "rebase", "cherry-pick", "revert":
		return config.ActionPush
	case "pull", "fetch", "checkout", "switch", "restore":
		return config.ActionClone
	case "branch":
		return branchAction(args)
	case "tag":
		return tagAction(args)
	case "stash":
		return stashAction(args)
	default:
		return config.ActionRead
	}
}

// branchAction classifies `git branch`: listing/filtering forms are reads,
// while naming a branch (create) or renaming is a write.
func branchAction(args []string) string {
	listFlags := map[string]bool{
		"-a": true, "--all": true, "-r": true, "--remotes": true,
		"-l": true, "--list": true, "-v": true, "-vv": true, "--verbose": true,
		"--show-current": true, "--contains": true, "--no-contains": true,
		"--merged": true, "--no-merged": true, "--points-at": true,
		"--format": true, "--column": true, "--sort": true,
	}
	nonFlag := false
	for _, a := range args[2:] {
		if listFlags[a] {
			return config.ActionRead
		}
		if !strings.HasPrefix(a, "-") {
			nonFlag = true
		}
	}
	if nonFlag {
		return config.ActionPush
	}
	return config.ActionRead
}

// tagAction classifies `git tag`: listing forms are reads, naming a tag
// (create/annotate) is a write.
func tagAction(args []string) string {
	for _, a := range args[2:] {
		if a == "-l" || a == "--list" {
			return config.ActionRead
		}
		if !strings.HasPrefix(a, "-") {
			return config.ActionPush
		}
	}
	return config.ActionRead
}

// stashAction classifies `git stash`: inspecting entries is a read, mutating
// the working tree (push/pop/apply, or the no-subcommand stash) is a write.
func stashAction(args []string) string {
	for _, a := range args[2:] {
		if strings.HasPrefix(a, "-") {
			continue
		}
		if a == "list" || a == "show" {
			return config.ActionRead
		}
		return config.ActionPush
	}
	return config.ActionPush
}

// ValidateRefName guards branch/tag names supplied by agents.
func ValidateRefName(name string) error {
	if name == "" {
		return fmt.Errorf("name must not be empty")
	}
	if strings.HasPrefix(name, "-") || strings.ContainsAny(name, " \t\n\r~^:?*[\\") ||
		strings.Contains(name, "..") {
		return fmt.Errorf("invalid ref name %q", name)
	}
	return nil
}

// ValidateRelPath guards pathspec arguments: relative, no traversal.
func ValidateRelPath(p string) error {
	if p == "" {
		return fmt.Errorf("path must not be empty")
	}
	if strings.HasPrefix(p, "/") || strings.Contains(p, "..") {
		return fmt.Errorf("path %q must stay inside the repository", p)
	}
	return nil
}

// LogLimit normalises a requested log limit.
func LogLimit(n int) string {
	if n <= 0 {
		return "20"
	}
	if n > 100 {
		return "100"
	}
	return strconv.Itoa(n)
}
