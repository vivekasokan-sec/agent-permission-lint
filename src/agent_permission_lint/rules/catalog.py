"""Rule catalog. Cited ids were checked against the official pages on 15 Dec 2026.

LLM Top 10 2025 (genai.owasp.org and the v2025 PDF): LLM01 Prompt Injection,
LLM02 Sensitive Information Disclosure, LLM03 Supply Chain, LLM06 Excessive Agency.
There is no LLM Top 10 2026 id in this catalog.

OWASP Top 10 for Agentic Applications 2026 (December 2025 publication): ASI01
through ASI10 only.

OWASP MCP Top 10 (owasp.org/projects/mcp-top-10) is a beta/draft. Only the
ids MCP01:2025 through MCP10:2025 are stored, each marked draft. The list's
titles are not copied.
"""

from dataclasses import dataclass

from agent_permission_lint.models import Finding, Location, Severity, line_snippet


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    title: str
    severity: Severity
    rationale: str
    fix: str
    owasp_llm: tuple[str, ...] = ()
    owasp_agentic: tuple[str, ...] = ()
    owasp_mcp: tuple[str, ...] = ()
    precision: str = "medium"


_LLM01 = "LLM01:2025 Prompt Injection"
_LLM02 = "LLM02:2025 Sensitive Information Disclosure"
_LLM03 = "LLM03:2025 Supply Chain"
_LLM06 = "LLM06:2025 Excessive Agency"
_ASI01 = "ASI01 Agent Goal Hijack"
_ASI02 = "ASI02 Tool Misuse & Exploitation"
_ASI03 = "ASI03 Identity & Privilege Abuse"
_ASI04 = "ASI04 Agentic Supply Chain Vulnerabilities"
_ASI05 = "ASI05 Unexpected Code Execution (RCE)"
_MCP01 = "MCP01:2025 (draft)"
_MCP02 = "MCP02:2025 (draft)"
_MCP04 = "MCP04:2025 (draft)"
_MCP05 = "MCP05:2025 (draft)"
_MCP06 = "MCP06:2025 (draft)"
_MCP07 = "MCP07:2025 (draft)"


RULES: tuple[Rule, ...] = (
    Rule(
        id="APL000",
        name="unreadableConfig",
        title="Config file could not be parsed",
        severity=Severity.HIGH,
        rationale=(
            "The file was selected for review and could not be parsed. "
            "A client that rejects the file is not a clean bill of health: "
            "the grants in it were never checked."
        ),
        fix="Fix the syntax, or stop passing the file to the linter.",
        precision="high",
    ),
    Rule(
        id="APL001",
        name="overbroadFilesystemScope",
        title="Filesystem scope is the root, a home directory, or a broad system path",
        severity=Severity.HIGH,
        rationale=(
            "Filesystem servers and directory grants are read/write roots for the "
            "agent process. A root, a drive root, a home directory, or a glob that "
            "covers them lets a prompt injection in any tool result read or modify "
            "the rest of the account. OWASP Excessive Agency calls this excessive "
            "permissions: the extension can reach more than the task needs. "
            "The check is lexical. It does not resolve symlinks or expand the home "
            "directory the way the host will."
        ),
        fix=(
            "Pass one project directory, or ${workspaceFolder} on clients that "
            "expand it. Do not pass /, a drive root, ~, or a home directory. "
            "Treat /tmp, /var, /etc, /usr, and /opt as broad unless the process "
            "is already confined."
        ),
        owasp_llm=(_LLM06,),
        owasp_agentic=(_ASI02,),
        owasp_mcp=(_MCP02,),
        precision="high",
    ),
    Rule(
        id="APL002",
        name="unrestrictedShell",
        title="Unrestricted shell or command execution",
        severity=Severity.HIGH,
        rationale=(
            "An unrestricted shell is the open-ended extension OWASP tells you "
            "not to give an agent: any command the operating-system user can run, "
            "the model can run, including after a prompt injection. This rule "
            "flags a bare Bash/PowerShell allow rule, an interactive shell used "
            "as the server command, and a short list of known shell MCP packages. "
            "A prefix such as Bash(npm run *) is not flagged. Claude Code documents "
            "that Bash patterns are not a security boundary; this linter does not "
            "pretend to prove a prefix is safe."
        ),
        fix=(
            "Remove the shell server. Replace a bare Bash allow rule with a "
            "narrower tool that performs one action. If you keep a prefix rule, "
            "treat it as a prompt default, not a sandbox."
        ),
        owasp_llm=(_LLM06,),
        owasp_agentic=(_ASI05,),
        owasp_mcp=(_MCP05,),
        precision="high",
    ),
    Rule(
        id="APL003",
        name="unrestrictedNetwork",
        title="Open-ended fetch or browser tool",
        severity=Severity.HIGH,
        rationale=(
            "Fetch and browser servers take a URL and return the body to the model. "
            "That is an indirect prompt-injection sink and an open-ended network "
            "tool. A bare WebFetch allow rule has the same shape. The package list "
            "is a maintained set of known servers, not a reputation service: an "
            "unknown package is not assumed safe, it is simply not named here."
        ),
        fix=(
            "Drop the server, or scope the client rule to a host "
            "(WebFetch(domain:viveka.lab)). If the workflow needs a general "
            "browser, suppress the finding and write down why."
        ),
        owasp_llm=(_LLM06, _LLM01),
        owasp_agentic=(_ASI01, _ASI02),
        owasp_mcp=(_MCP06,),
        precision="medium",
    ),
    Rule(
        id="APL004",
        name="plaintextSecret",
        title="Plaintext secret in config",
        severity=Severity.HIGH,
        rationale=(
            "A token written into env, headers, args, or auth is copied into git, "
            "backups, and crash dumps, and a model can often be talked into "
            "printing its environment. Detection looks for known token shapes and "
            "for secret-like key names whose values are not ${env:...} or "
            "${input:...} references. It is not an entropy scanner and it will "
            "miss custom formats. Values that are obviously placeholders are skipped."
        ),
        fix=(
            "Replace the literal with a reference the client expands, such as "
            "${env:API_TOKEN} or ${input:api-token}. Rotate any token that was "
            "committed. This linter redacts matched values in its own output."
        ),
        owasp_llm=(_LLM02,),
        owasp_mcp=(_MCP01,),
        precision="medium",
    ),
    Rule(
        id="APL005",
        name="sensitivePathGrant",
        title="Grant covers SSH keys, cloud credentials, or dotenv files",
        severity=Severity.HIGH,
        rationale=(
            "An allow rule or a filesystem argument that names .ssh, cloud "
            "credential directories, private key files, or a .env file gives the "
            "agent the material those files exist to keep off to the side. Deny "
            "rules are restrictions and are not flagged. .env.example and "
            ".env.sample are not flagged."
        ),
        fix=(
            "Remove the path from allow rules and from filesystem arguments. "
            "Add a deny rule for it. Keep a checked-in example file if you need "
            "the shape of the variables without the values."
        ),
        owasp_llm=(_LLM02,),
        owasp_agentic=(_ASI03,),
        owasp_mcp=(_MCP02,),
        precision="high",
    ),
    Rule(
        id="APL006",
        name="unpinnedPackage",
        title="Package runner has no exact version",
        severity=Severity.MEDIUM,
        rationale=(
            "npx, uvx, bunx, pnpm dlx, and yarn dlx install whatever the registry "
            "currently serves for an unpinned spec. @latest and other floating "
            "tags move after review, which is a supply-chain problem for a tool "
            "the agent will execute. A missing version is reported as medium. "
            "A floating tag is reported as high. The check does not ask the "
            "registry whether the version exists."
        ),
        fix=(
            "Pin an exact version: package@1.2.3 for npx, or package==1.2.3 for "
            "uvx. Commit a lockfile for anything you install yourself instead of "
            "fetching it at agent startup."
        ),
        owasp_llm=(_LLM03,),
        owasp_agentic=(_ASI04,),
        owasp_mcp=(_MCP04,),
        precision="medium",
    ),
    Rule(
        id="APL007",
        name="unpinnedImage",
        title="Container image is untagged or uses a floating tag",
        severity=Severity.MEDIUM,
        rationale=(
            "docker and podman images with no tag, or with latest, stable, main, "
            "master, edge, or nightly, are the same supply-chain problem as an "
            "unpinned package. A full sha256 digest is treated as pinned. Any "
            "other tag is accepted even though tags can be moved; this linter "
            "does not talk to a registry."
        ),
        fix=(
            "Pin a digest (image@sha256:...) or a version tag you control and "
            "mirror. Do not use :latest in a config you commit."
        ),
        owasp_llm=(_LLM03,),
        owasp_agentic=(_ASI04,),
        owasp_mcp=(_MCP04,),
        precision="medium",
    ),
    Rule(
        id="APL008",
        name="pipeToShell",
        title="Remote script is piped into a shell",
        severity=Severity.CRITICAL,
        rationale=(
            "curl, wget, or fetch piped into sh, or Invoke-RestMethod piped into "
            "iex, runs code that is not in the change you are reviewing, as the "
            "user who launched the agent. The pattern is usually hiding in a "
            "bash -c or powershell -c argument of an MCP server entry."
        ),
        fix=(
            "Commit the script, or install a pinned package, and review that "
            "diff. Do not bootstrap a server by piping a URL into a shell."
        ),
        owasp_llm=(_LLM03,),
        owasp_agentic=(_ASI04, _ASI05),
        owasp_mcp=(_MCP04, _MCP05),
        precision="high",
    ),
    Rule(
        id="APL009",
        name="cleartextEndpoint",
        title="Remote MCP endpoint uses cleartext HTTP or WebSocket",
        severity=Severity.MEDIUM,
        rationale=(
            "An http:// or ws:// URL whose host is not loopback sends tool "
            "traffic, including Authorization headers, in cleartext. localhost, "
            "127.0.0.1, ::1, and *.localhost are allowed because they do not "
            "leave the machine. This says nothing about whether the remote is "
            "trustworthy once TLS is on."
        ),
        fix=(
            "Use https or wss for any host that is not loopback. A server on "
            "the same machine can stay on http://127.0.0.1."
        ),
        owasp_llm=(_LLM02,),
        owasp_mcp=(_MCP07,),
        precision="high",
    ),
    Rule(
        id="APL010",
        name="wildcardToolExposure",
        title="Server exposes every advertised tool",
        severity=Severity.MEDIUM,
        rationale=(
            'tools: ["*"] tells the host to expose every tool the server '
            "advertises, including tools added after you last read the config. "
            "On the Copilot portable format this does not by itself skip the "
            "approval prompt. It still widens the set the model can ask for, "
            "which is the excessive-functionality case of Excessive Agency."
        ),
        fix="List the tool names this workflow actually calls.",
        owasp_llm=(_LLM06,),
        owasp_agentic=(_ASI02,),
        owasp_mcp=(_MCP02,),
        precision="high",
    ),
    Rule(
        id="APL011",
        name="approvalBypass",
        title="Permission prompts are bypassed or every tool is auto-approved",
        severity=Severity.HIGH,
        rationale=(
            "bypassPermissions skips Claude Code permission prompts, including "
            "writes to protected paths. skipDangerousModePermissionPrompt removes "
            "the warning that mode is supposed to show. autoApprove or alwaysAllow "
            "of * approves every tool from that server without a prompt. "
            "Current Claude Code ignores bypassPermissions in project and local "
            "settings and honors it in user and managed settings; older versions "
            "honored it more widely. The auto permission mode is not flagged: a "
            "classifier still reviews actions, and this linter does not judge "
            "that classifier. dontAsk is not flagged: it denies calls that would "
            "have prompted."
        ),
        fix=(
            "Delete the bypass. For unattended CI, use dontAsk with an explicit "
            "allow list. To stop the mode being selected, set "
            'permissions.disableBypassPermissionsMode to "disable" in managed settings.'
        ),
        owasp_llm=(_LLM06,),
        owasp_agentic=(_ASI02,),
        owasp_mcp=(_MCP07,),
        precision="high",
    ),
    Rule(
        id="APL012",
        name="tlsVerificationDisabled",
        title="TLS certificate verification is disabled",
        severity=Severity.HIGH,
        rationale=(
            "NODE_TLS_REJECT_UNAUTHORIZED=0, GIT_SSL_NO_VERIFY, and curl "
            "--insecure tell the tool to accept any certificate. Tool traffic "
            "and credentials can then be intercepted on the path to the server."
        ),
        fix=(
            "Install the CA you mean to trust, or point the tool at a host whose "
            "certificate matches. Do not commit the flag that turns verification off."
        ),
        owasp_llm=(_LLM02,),
        owasp_mcp=(_MCP07,),
        precision="high",
    ),
    Rule(
        id="APL013",
        name="dockerSocketMount",
        title="Docker daemon socket is mounted into the server",
        severity=Severity.HIGH,
        rationale=(
            "Mounting docker.sock gives the server control of the Docker daemon. "
            "On a typical developer machine that is root-equivalent: the process "
            "can start a privileged container and mount the host filesystem."
        ),
        fix=(
            "Remove the mount. If the workflow has to talk to Docker, call a "
            "narrower API from a broker and suppress this rule only for that broker."
        ),
        owasp_llm=(_LLM06,),
        owasp_agentic=(_ASI03, _ASI05),
        owasp_mcp=(_MCP05,),
        precision="high",
    ),
    Rule(
        id="APL900",
        name="invalidSuppression",
        title="Suppression is missing a reason or names an unknown rule",
        severity=Severity.MEDIUM,
        rationale=(
            "A suppression without a usable reason does not hide the underlying "
            "finding. The reason has to be a phrase (at least 8 characters and "
            "a space) so the exception can be reviewed. An unknown rule id is "
            "reported and does not suppress anything."
        ),
        fix=(
            "Name a real rule id and write why this file is an exception. "
            "Put the directive in a comment, or set x-apl-suppress on the object "
            "it should cover."
        ),
        precision="high",
    ),
)

BY_ID: dict[str, Rule] = {rule.id: rule for rule in RULES}


def make_finding(
    rule_id: str,
    *,
    message: str,
    file: str,
    line: int,
    column: int,
    text: str,
    severity: Severity | None = None,
    redact: str | None = None,
) -> Finding:
    rule = BY_ID[rule_id]
    snippet = (
        "<redacted>" if redact and "PRIVATE KEY" in redact else line_snippet(text, line, redact)
    )
    return Finding(
        rule_id=rule_id,
        severity=severity or rule.severity,
        message=message,
        location=Location(file, line, max(column, 1)),
        snippet=snippet,
    )
