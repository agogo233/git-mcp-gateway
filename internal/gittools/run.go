// Package gittools builds git command lines for the semantic tools and
// validates agent-supplied arguments for the run_git escape hatch.
package gittools

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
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
// point origin at an attacker-controlled server). Remote changes go through
// the dedicated git_set_remote tool, which validates the host.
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
		// --repo=<url> selects an arbitrary remote while looking like a flag,
		// so the URL-shaped-argument check below never sees it. The network
		// subcommands may only ever talk to origin.
		if (sub == "push" || sub == "fetch" || sub == "pull") &&
			(a == "--repo" || strings.HasPrefix(a, "--repo=")) {
			return fmt.Errorf("argument %q is not allowed (origin only)", a)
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
		case "diff":
			// --no-index diffs files outside the repository: it would let an
			// agent read any file the gateway process can see (e.g. its own
			// environment). Repository diffs stay allowed.
			if a == "--no-index" {
				return fmt.Errorf("argument %q is not allowed", a)
			}
		case "commit":
			// -F/--file read the commit message from an arbitrary host file;
			// -m stays allowed. Prefix match also catches the attached short
			// form "-F<path>", the only -F-style short flag commit has.
			if strings.HasPrefix(a, "-F") || a == "--file" || strings.HasPrefix(a, "--file=") {
				return fmt.Errorf("argument %q is not allowed", a)
			}
		case "grep":
			// -O / --open-files-in-pager spawn an external pager command,
			// which would be arbitrary code execution on the host. -f/--file
			// would read match patterns from an arbitrary host file (prefix
			// match catches the attached form "-f<path>"); --no-index is
			// defence in depth on top of the diff case.
			if a == "-O" || strings.HasPrefix(a, "--open-files-in-pager") ||
				strings.HasPrefix(a, "-f") || a == "--file" || strings.HasPrefix(a, "--file=") ||
				a == "--no-index" {
				return fmt.Errorf("argument %q is not allowed", a)
			}
		case "blame":
			// --contents pretends an arbitrary host file is the working-tree
			// version and blames it, so unmatched lines leak the file's
			// content into the tool output.
			if a == "--contents" || strings.HasPrefix(a, "--contents=") {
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
				return fmt.Errorf("git remote %s is not allowed (use git_set_remote)", a)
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
