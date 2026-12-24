#!/usr/bin/env python3
"""Validate tacive plugin manifests, marketplace catalogs, skills, assets, and server.json
against Claude, OpenAI (ChatGPT/Codex), Cursor, and Official MCP Registry rules."""

from __future__ import annotations

import json
import os
import re
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PLUGIN = ROOT / "plugins" / "universal"
CLAUDE_PLUGIN = ROOT / "plugins" / "tacive"

OPENAI_CATEGORIES = {
    "Productivity",
    "Creativity",
    "Developer Tools",
    "Business & Operations",
    "Data & Analytics",
    "Communication",
    "Education & Research",
    "Security",
    "Finance",
    "Healthcare",
    "Travel",
    "Entertainment",
    "Other",
}

SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")
HEX_COLOR_RE = re.compile(r"^#[0-9A-Fa-f]{6}$")
PLUGIN_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}[a-z0-9]$|^[a-z0-9]$")

errors: list[str] = []


def check(cond: bool, msg: str) -> None:
    if not cond:
        errors.append(msg)


def load_json(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        check(isinstance(data, dict), f"{path.relative_to(ROOT)}: top-level JSON must be an object")
        return data if isinstance(data, dict) else {}
    except Exception as exc:
        errors.append(f"{path.relative_to(ROOT)}: invalid JSON: {exc}")
        return {}


def srgb_luminance(hex_color: str) -> float:
    r = int(hex_color[1:3], 16) / 255.0
    g = int(hex_color[3:5], 16) / 255.0
    b = int(hex_color[5:7], 16) / 255.0

    def lin(c: float) -> float:
        return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4

    return 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b)


def contrast_ratio(hex1: str, hex2: str) -> float:
    l1, l2 = srgb_luminance(hex1), srgb_luminance(hex2)
    lighter, darker = max(l1, l2), min(l1, l2)
    return (lighter + 0.05) / (darker + 0.05)


def png_dimensions(path: Path) -> tuple[int, int]:
    raw = path.read_bytes()
    check(raw[:8] == b"\x89PNG\r\n\x1a\n", f"{path.relative_to(ROOT)}: invalid PNG header")
    w, h = struct.unpack(">II", raw[16:24])
    return w, h


def parse_frontmatter(md_text: str, label: str) -> tuple[dict[str, str], str]:
    check(md_text.startswith("---\n"), f"{label}: missing opening YAML frontmatter ---")
    parts = md_text.split("\n---\n", 1)
    check(len(parts) == 2, f"{label}: missing closing YAML frontmatter ---")
    if len(parts) != 2:
        return {}, ""
    fm_block, body = parts[0][4:], parts[1]
    meta: dict[str, str] = {}
    for line in fm_block.splitlines():
        if not line.strip() or line.strip().startswith("#"):
            continue
        if ":" in line:
            k, v = line.split(":", 1)
            meta[k.strip()] = v.strip().strip('"').strip("'")
    return meta, body.strip()


def validate_server_json() -> None:
    path = ROOT / "server.json"
    data = load_json(path)
    check(data.get("$schema", "").startswith("https://static.modelcontextprotocol.io/schemas/"), "server.json: missing official $schema")
    name = data.get("name", "")
    check("/" in name and name.startswith("com.tacive/"), f"server.json: unexpected name {name!r}")
    desc = data.get("description", "")
    check(0 < len(desc) <= 100, f"server.json: description must be 1..100 chars (got {len(desc)})")
    version = data.get("version", "")
    check(bool(SEMVER_RE.match(version)) and "x" not in version.lower(), f"server.json: invalid version {version!r}")
    remotes = data.get("remotes", [])
    check(isinstance(remotes, list) and len(remotes) >= 1, "server.json: expected at least one remote")
    for remote in remotes:
        check(remote.get("type") in {"streamable-http", "sse"}, f"server.json: invalid remote type {remote.get('type')!r}")
        check(remote.get("url", "").startswith("https://"), f"server.json: remote url must be https: {remote.get('url')!r}")


def validate_plugin_files() -> None:
    check(PLUGIN.is_dir(), "plugins/tacive directory missing")
    for p in PLUGIN.rglob("*"):
        check(not p.is_symlink(), f"{p.relative_to(ROOT)}: symlinks are forbidden in plugins")
        check(p.name not in {".DS_Store", "Thumbs.db", "desktop.ini", "__MACOSX"}, f"{p.relative_to(ROOT)}: forbidden OS file")
        if p.is_file():
            size = p.stat().st_size
            if p.suffix.lower() not in {".png", ".jpg", ".jpeg", ".gif", ".webp"}:
                check(size < 256 * 1024, f"{p.relative_to(ROOT)}: text file exceeds 256 KiB ({size})")
            else:
                check(size < 5 * 1024 * 1024, f"{p.relative_to(ROOT)}: image exceeds 5 MiB ({size})")

    # README >= 40 words outside code blocks + no bundled image paths in backticks
    readme_path = PLUGIN / "README.md"
    check(readme_path.is_file(), "plugins/tacive/README.md missing")
    if readme_path.is_file():
        readme = readme_path.read_text(encoding="utf-8")
        no_code = re.sub(r"```.*?```", "", readme, flags=re.DOTALL)
        words = re.findall(r"[A-Za-z0-9'-]+", no_code)
        check(len(words) >= 40, f"plugins/tacive/README.md: needs >= 40 words outside code blocks (got {len(words)})")
        check("`assets/" not in readme and "`./assets/" not in readme, "README.md must not put bundled image paths in backticks")

    check((PLUGIN / "LICENSE").is_file(), "plugins/tacive/LICENSE missing")

    # Square PNG logo check (OpenAI + Cursor)
    logo = PLUGIN / "assets" / "logo.png"
    check(logo.is_file(), "plugins/tacive/assets/logo.png missing")
    if logo.is_file():
        w, h = png_dimensions(logo)
        check(w == h and 48 <= w <= 4096, f"logo.png must be square 48..4096px (got {w}x{h})")


def validate_portable_and_openai_manifests() -> None:
    pj = load_json(PLUGIN / "plugin.json")
    name = pj.get("name", "")
    check(bool(PLUGIN_NAME_RE.match(name)) and len(name) <= 64, f"plugin.json: invalid name {name!r}")
    check(bool(SEMVER_RE.match(pj.get("version", ""))), "plugin.json: invalid semver version")
    check(0 < len(pj.get("description", "")) <= 1024, "plugin.json: description must be 1..1024 chars")
    check(bool(pj.get("author", {}).get("name")), "plugin.json: author.name required")

    oai = pj.get("extensions", {}).get("com.openai", {})
    iface = oai.get("interface", {})
    check(0 < len(iface.get("displayName", "")) <= 30, "OpenAI displayName must be 1..30 chars")
    check(0 < len(iface.get("shortDescription", "")) <= 30, f"OpenAI shortDescription must be 1..30 chars (got {len(iface.get('shortDescription', ''))})")
    check(0 < len(iface.get("longDescription", "")) <= 4000, "OpenAI longDescription must be 1..4000 chars")
    check(0 < len(iface.get("developerName", "")) <= 80, "OpenAI developerName must be 1..80 chars")
    check(iface.get("category") in OPENAI_CATEGORIES, f"OpenAI category invalid: {iface.get('category')!r}")

    for url_field in ("websiteURL", "privacyPolicyURL", "termsOfServiceURL", "supportURL"):
        val = iface.get(url_field, "")
        check(val.startswith("https://") and len(val) <= 1024, f"OpenAI {url_field} must be HTTPS <=1024 chars")

    caps = iface.get("capabilities", [])
    check(isinstance(caps, list) and 0 < len(caps) <= 20, "OpenAI capabilities must have 1..20 entries")
    for cap in caps:
        check(isinstance(cap, str) and "\n" not in cap and 0 < len(cap) <= 120, f"OpenAI capability invalid: {cap!r}")

    prompts = iface.get("defaultPrompt", [])
    check(isinstance(prompts, list) and 0 < len(prompts) <= 3, "OpenAI defaultPrompt must have 1..3 entries")
    for prompt in prompts:
        check(isinstance(prompt, str) and "\n" not in prompt and "@" not in prompt and 0 < len(prompt) <= 128, f"OpenAI defaultPrompt invalid: {prompt!r}")

    bc = iface.get("brandColor", "")
    bcd = iface.get("brandColorDark", "")
    check(bool(HEX_COLOR_RE.match(bc)) and contrast_ratio(bc, "#FFFFFF") >= 2.0, f"OpenAI brandColor {bc!r} contrast vs #FFFFFF < 2:1")
    check(bool(HEX_COLOR_RE.match(bcd)) and contrast_ratio(bcd, "#212121") >= 2.0, f"OpenAI brandColorDark {bcd!r} contrast vs #212121 < 2:1")

    for asset_field in ("logo", "composerIcon"):
        rel = iface.get(asset_field, "")
        check(rel.startswith("./") and (PLUGIN / rel).is_file(), f"OpenAI {asset_field} must start with ./ and exist: {rel!r}")

    onboarding = oai.get("onboardingSkill", "")
    if onboarding:
        check(onboarding.startswith("./") and (PLUGIN / onboarding).is_file(), f"OpenAI onboardingSkill missing: {onboarding!r}")

    # Repo mcp.json must stay a minimal remote HTTPS declaration (no oauth/extensions/${...})
    # so Claude's plugin directory validator allows it alongside .mcp.json.
    # OpenAI's OAuth DCR metadata is injected by scripts/package-openai-plugin.sh.
    mj = load_json(PLUGIN / "mcp.json")
    check(set(mj.keys()) == {"mcpServers"}, f"mcp.json: unexpected top-level keys {sorted(mj.keys())}")
    srv = mj.get("mcpServers", {}).get("tacive", {})
    check(set(srv.keys()) == {"type", "url"}, f"mcp.json: tacive entry must contain only type and url (got {sorted(srv.keys())})")
    check(srv.get("type") == "http", "mcp.json: tacive type must be http")
    check(srv.get("url") == "https://tacive.com/mcp", "mcp.json: tacive url must be https://tacive.com/mcp")


def validate_claude_and_cursor_manifests() -> None:
    check(CLAUDE_PLUGIN.is_dir(), "plugins/tacive directory missing")
    check(not (PLUGIN / ".claude-plugin").exists(), "plugins/universal/.claude-plugin should not exist (use plugins/tacive)")
    check(not (PLUGIN / ".mcp.json").exists(), "plugins/universal/.mcp.json should not exist (use plugins/tacive)")

    cp = load_json(CLAUDE_PLUGIN / ".claude-plugin" / "plugin.json")
    check(cp.get("name") == "tacive", "plugins/tacive/.claude-plugin/plugin.json: name must be tacive")
    check(bool(cp.get("displayName")), "plugins/tacive/.claude-plugin/plugin.json: displayName required")
    check(bool(SEMVER_RE.match(cp.get("version", ""))), "plugins/tacive/.claude-plugin/plugin.json: invalid version")
    check(bool(cp.get("license")), "plugins/tacive/.claude-plugin/plugin.json: license required")
    check(cp.get("privacyPolicyUrl", "").startswith("https://"), "plugins/tacive/.claude-plugin/plugin.json: privacyPolicyUrl must be HTTPS")
    check("icon" not in cp, "plugins/tacive/.claude-plugin/plugin.json: omit 'icon' (Claude auto-discovers .claude-plugin/icon.png without warning)")

    claude_icon = CLAUDE_PLUGIN / ".claude-plugin" / "icon.png"
    check(claude_icon.is_file(), "plugins/tacive/.claude-plugin/icon.png missing")
    logo = PLUGIN / "assets" / "logo.png"
    if claude_icon.is_file() and logo.is_file():
        check(claude_icon.read_bytes() == logo.read_bytes(), "plugins/tacive/.claude-plugin/icon.png must match plugins/universal/assets/logo.png")

    # Enforce Claude Directory policy: sole image is .claude-plugin/icon.png, no fonts,
    # no other-harness manifests, and no text file referencing image paths.
    media_exts = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ttf", ".otf", ".woff", ".woff2"}
    for p in CLAUDE_PLUGIN.rglob("*"):
        check(not p.is_symlink(), f"{p.relative_to(ROOT)}: symlinks are forbidden in plugins")
        check(p.name not in {".DS_Store", "Thumbs.db", "desktop.ini", "__MACOSX"}, f"{p.relative_to(ROOT)}: forbidden OS file")
        if p.is_file():
            rel = p.relative_to(CLAUDE_PLUGIN).as_posix()
            if p.suffix.lower() in media_exts:
                check(rel == ".claude-plugin/icon.png", f"plugins/tacive/{rel}: unexpected extra image/font (Claude Directory allows only .claude-plugin/icon.png)")
            else:
                text = p.read_text(encoding="utf-8")
                check("icon.png" not in text and "logo.png" not in text, f"plugins/tacive/{rel}: must not reference image files in text")
                check(not re.search(r"\bpass\b", text, re.IGNORECASE) or rel == "LICENSE", f"plugins/tacive/{rel}: avoid standalone word 'pass'")

    # Keep shared files byte-for-byte synced between plugins/tacive (Claude) and plugins/universal
    for shared_rel in ("README.md", "LICENSE"):
        a, b = CLAUDE_PLUGIN / shared_rel, PLUGIN / shared_rel
        check(a.is_file() and b.is_file() and a.read_bytes() == b.read_bytes(), f"plugins/tacive/{shared_rel} must match plugins/universal/{shared_rel}")
    tacive_skills = sorted(p.name for p in (PLUGIN / "skills").iterdir() if p.is_dir())
    claude_skills = sorted(p.name for p in (CLAUDE_PLUGIN / "skills").iterdir() if p.is_dir())
    check(claude_skills == tacive_skills, f"plugins/tacive/skills {claude_skills} must match plugins/universal/skills {tacive_skills}")
    for sname in tacive_skills:
        a, b = CLAUDE_PLUGIN / "skills" / sname / "SKILL.md", PLUGIN / "skills" / sname / "SKILL.md"
        check(a.is_file() and b.is_file() and a.read_bytes() == b.read_bytes(), f"plugins/tacive/skills/{sname}/SKILL.md must match plugins/universal/skills/{sname}/SKILL.md")

    cmcp = load_json(CLAUDE_PLUGIN / ".mcp.json")
    csrv = cmcp.get("mcpServers", {}).get("tacive", {})
    check(csrv.get("type") == "http", "plugins/tacive/.mcp.json: type must be http")
    check(csrv.get("url") == "https://tacive.com/mcp", "plugins/tacive/.mcp.json: url must be https://tacive.com/mcp")

    curp = load_json(PLUGIN / ".cursor-plugin" / "plugin.json")
    check(curp.get("name") == "tacive", ".cursor-plugin/plugin.json: name must be tacive")
    check((PLUGIN / curp.get("logo", "")).is_file(), ".cursor-plugin/plugin.json: logo path missing")

    # Root marketplace files
    cm = load_json(ROOT / ".claude-plugin" / "marketplace.json")
    check(cm.get("plugins", [{}])[0].get("source") == "./plugins/tacive", "root .claude-plugin/marketplace.json source mismatch")
    curm = load_json(ROOT / ".cursor-plugin" / "marketplace.json")
    check(curm.get("plugins", [{}])[0].get("source") == "plugins/universal", "root .cursor-plugin/marketplace.json source mismatch")
    agm = load_json(ROOT / ".agents" / "plugins" / "marketplace.json")
    check(agm.get("plugins", [{}])[0].get("source", {}).get("path") == "./plugins/universal", "root .agents/plugins/marketplace.json source mismatch")


ANTIGRAVITY_ALLOWED_KEYS = {
    "$schema",
    "name",
    "displayName",
    "description",
    "version",
    "disabled",
    "logo",
    "suggestedPrompts",
    "skills",
    "author",
    "homepage",
    "repository",
    "license",
    "keywords",
    "extensions",
}


def validate_antigravity_and_gemini() -> None:
    agp = load_json(PLUGIN / ".antigravity-plugin" / "plugin.json")
    check(agp.get("$schema") == "https://antigravity.google/schemas/v1/plugin.json", ".antigravity-plugin/plugin.json: invalid $schema")
    unknown = set(agp.keys()) - ANTIGRAVITY_ALLOWED_KEYS
    check(not unknown, f".antigravity-plugin/plugin.json: disallowed properties {sorted(unknown)}")
    check(agp.get("name") == "tacive", ".antigravity-plugin/plugin.json: name must be tacive")
    check(bool(agp.get("displayName")), ".antigravity-plugin/plugin.json: displayName required")
    check(bool(agp.get("description")), ".antigravity-plugin/plugin.json: description required")
    check(bool(SEMVER_RE.match(agp.get("version", ""))), ".antigravity-plugin/plugin.json: invalid semver version")
    logo_rel = agp.get("logo", "")
    logo_path = PLUGIN / logo_rel
    check(bool(logo_rel) and logo_path.is_file(), ".antigravity-plugin/plugin.json: logo file missing")
    if logo_path.is_file():
        w, h = png_dimensions(logo_path)
        check(w == h and w >= 128, f"Antigravity logo must be square >=128x128px (got {w}x{h})")
    prompts = agp.get("suggestedPrompts", [])
    check(isinstance(prompts, list) and 1 <= len(prompts) <= 3, ".antigravity-plugin/plugin.json: suggestedPrompts must have 1..3 items")

    ag_mcp = load_json(PLUGIN / "mcp_config.json")
    ag_srv = ag_mcp.get("mcpServers", {}).get("tacive", {})
    check(ag_srv.get("url") == "https://tacive.com/mcp", "mcp_config.json: tacive url must be https://tacive.com/mcp")

    gem = load_json(ROOT / "gemini-extension.json")
    check(gem.get("name") == "tacive", "gemini-extension.json: name must be tacive")
    check(bool(SEMVER_RE.match(gem.get("version", ""))), "gemini-extension.json: invalid semver version")
    gem_srv = gem.get("mcpServers", {}).get("tacive", {})
    check(gem_srv.get("httpUrl") == "https://tacive.com/mcp", "gemini-extension.json: tacive httpUrl must be https://tacive.com/mcp")


def validate_skills_and_rules() -> None:
    skills_dir = PLUGIN / "skills"
    skill_dirs = sorted(p for p in skills_dir.iterdir() if p.is_dir())
    check(len(skill_dirs) >= 1, "skills/ must contain at least one skill directory")
    for sdir in skill_dirs:
        check(not sdir.name.startswith("."), f"skill dir {sdir.name!r} cannot be hidden")
        skill_md = sdir / "SKILL.md"
        check(skill_md.is_file(), f"{skill_md.relative_to(ROOT)} missing")
        if skill_md.is_file():
            meta, body = parse_frontmatter(skill_md.read_text(encoding="utf-8"), str(skill_md.relative_to(ROOT)))
            check(meta.get("name") == sdir.name, f"{skill_md.relative_to(ROOT)}: frontmatter name must match folder {sdir.name!r}")
            check(len(f"tacive:{sdir.name}") <= 64, f"plugin:skill identity too long for {sdir.name!r}")
            desc = meta.get("description", "")
            check(0 < len(desc) <= 1024, f"{skill_md.relative_to(ROOT)}: description must be 1..1024 chars")
            check(len(body) > 0, f"{skill_md.relative_to(ROOT)}: body must not be empty")
            # Avoid standalone "pass" word which trips Claude Directory's Unix `pass` CLI scanner.
            check(not re.search(r"\bpass\b", body, re.IGNORECASE), f"{skill_md.relative_to(ROOT)}: avoid standalone word 'pass' (trips Claude credential scanner)")

        oai_yaml = sdir / "agents" / "openai.yaml"
        check(oai_yaml.is_file(), f"{oai_yaml.relative_to(ROOT)} missing")

    rule_md = PLUGIN / "rules" / "tacive-context.md"
    check(rule_md.is_file(), "plugins/tacive/rules/tacive-context.md missing")
    if rule_md.is_file():
        meta, body = parse_frontmatter(rule_md.read_text(encoding="utf-8"), str(rule_md.relative_to(ROOT)))
        check(meta.get("trigger") in {"always_on", "model_decision", "glob", "manual"}, "tacive-context.md: valid Antigravity trigger required")
        check(bool(meta.get("description")), "tacive-context.md: frontmatter description required")
        check(len(body) > 0, "tacive-context.md: body must not be empty")
        check(not re.search(r"\bpass\b", body, re.IGNORECASE), "tacive-context.md: avoid standalone word 'pass' (trips Claude credential scanner)")


def main() -> int:
    validate_server_json()
    validate_plugin_files()
    validate_portable_and_openai_manifests()
    validate_claude_and_cursor_manifests()
    validate_antigravity_and_gemini()
    validate_skills_and_rules()

    if errors:
        print("Plugin validation FAILED:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print("All plugin manifests, marketplaces, skills, assets, server.json, and gemini-extension.json passed validation.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
