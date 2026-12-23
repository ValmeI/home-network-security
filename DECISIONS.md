# Decisions

What was decided in this repo, why, and what was not done.

## Constraints
- AdGuard Home is the DNS filter. The agent reads its query log and changes its user rules over its HTTP API.
- The router is an Asus router that is read over SSH. It reboots every night at 05:00, so network errors around that time are not bugs.
- Python 3.12 with uv. Dependencies are pinned in `pyproject.toml` and `uv.lock`.
- The model is OpenAI, called through the chat completions API with a JSON reply.
- The agent runs from any directory (for example cron), so relative paths in the config are resolved from the repo folder.

## A person approves every block
- **Chosen:** The model only recommends. The user picks what to apply in the terminal, and the prompt tells the model that nothing is blocked automatically.
- **Not chosen:** An automatic blocking mode. It was added once and later removed.
- **Status:** active

## Reverts are kept forever
- **Chosen:** `revert` removes the block and records the reason. A reverted domain, and its siblings that share the last N name parts, is never offered again. Skipped recommendations are shown again, because skipping is not approval.
- **Why:** A block the user undid is a real false positive.
- **Status:** active

## Domain safety rules live in code, not only in the prompt
- **Chosen:** The code drops any suggestion that is already covered, absent from the log, or unsafe. Unsafe means a trusted, allowed or protected domain, a name part that starts with a never-block keyword (login, pay, auth, ocsp, ntp and similar), or a bare TLD or public suffix.
- **Not chosen:** Trust the prompt alone. Why: the model's text is advice, and the code must hold the line for payments, logins, captcha, certificates, time sync, updates and connectivity checks.
- **Why:** A missed block costs little. A broken site costs a lot.
- **Status:** active

## Domain matching is by label, not by substring
- **Chosen:** Match exact names, subdomains and AdGuard-style wildcards. Keyword checks match whole name parts.
- **Not chosen:** Substring matching. Why: `github.com.evil.top` would match `github.com`, and `ads` would match `downloads`.
- **Status:** active

## Whole-domain block only when the parent is clearly safe
- **Chosen:** A whole-domain block needs a real parent, not a public suffix, and nothing trusted, protected or allowed under it. Shared hosting and cloud domains (`no_parent_block_domains`) get subdomain blocks only. Vendors that run working site features (`protected_vendor_domains`) are never blocked.
- **Why:** Blocking a whole domain breaks sites in ways that are hard to debug. When in doubt, block only the subdomain.
- **Status:** active

## Trusted domains match by suffix
- **Chosen:** A trusted domain covers its subdomains. Heuristic checks for odd TLDs and random-looking names are skipped for trusted domains. `amazonaws.com` was taken out of the trusted list.
- **Status:** active

## Router read-only key
- **Chosen:** The agent has its own SSH key that the router limits to one fixed read command. The command in the router and `COMMAND` in `router.py` must match. A failed router call fails the run.
- **Why:** A bug or a compromised host then cannot change the router.
- **Cost:** The router command must be edited in two places if it changes.
- **Status:** active. See [README.md](README.md).

## The model sees device labels, never raw LAN IPs
- **Chosen:** Label from `device_names`, else the router nickname or DHCP name, else `devNN` from the last address part.
- **Why:** Raw LAN addresses never reach the model.
- **Status:** active

## Compact summary for the model
- **Chosen:** Plain-text sections (reverts, history, possibly broken, skipped, suspicious, other). Numbered sibling hosts collapse into one pattern line, and the model may recommend a wildcard for a family that is all telemetry. If the model rejects the prompt as too long, retry with half as many low-count domains.
- **Status:** active

## Query log is cached per day
- **Chosen:** Keep per-day query counts on disk, so each run fetches only new log entries. The window is `querylog_window_days`, and older days are dropped.
- **Cost:** The window is day-sized, so the oldest kept day may hold a few hours beyond the window.
- **Status:** active

## Safe writes to AdGuard rules
- **Chosen:** Every change backs up all user rules first and keeps the newest `rules_backup_keep` copies. A change that would remove an allow rule is refused. A missing rules key raises, because writing back an empty list would wipe every rule.
- **Chosen:** A block rule gets a comment with the reason, in one write. Subdomain rules that the new block makes redundant are removed and listed in that comment, so a revert can restore them. Reason text is cleaned so it cannot add rules or fake the marker.
- **Chosen:** Undoing a domain that is still blocked by a parent, wildcard or blocklist adds one allow rule, so the rest stays blocked.
- **Status:** active

## Unblock suggestions only for retry storms
- **Chosen:** A blocked domain that one device retried at least `retry_storm_min_blocked` times is shown to the model as possibly broken. The model may suggest an unblock only when the domain is plausibly needed for the device to work.
- **Not chosen:** Unblock every domain that is retried a lot. Why: ads and trackers retry a lot when blocked, and that is expected.
- **Status:** active

## Config is split into a shared file and a private file
- **Chosen:** `config.yaml` is committed and has the shared settings. `private.yaml` is not in git and holds credentials, the API key and personal domains. A list in both files is joined. Any other key may be in only one file. Every key is required, and a missing one fails at startup.
- **Why:** Credentials and personal domains stay out of git, and the shared settings are in one place.
- **Status:** active

## Agent state and logs stay out of git
- **Chosen:** The state file, query log cache, run logs and rules backups are ignored by git.
- **Why:** They expose network activity.
- **Status:** active

## Moved from Anthropic to OpenAI
- **Chosen:** OpenAI models through the chat completions API with a JSON object reply. The first version used Anthropic Claude.
- **Status:** active

## check.py only reports
- **Chosen:** The safety checks mail and log what they find. They never block a domain or change the router.
- **Not chosen:** Add the proxyware domains as AdGuard block rules. Why: the user wants no automatic blocking on the network.
- **Status:** active

## Router settings are compared by hash
- **Chosen:** The router command prints an md5 of each watched setting. A changed hash is an alert, and the new value becomes the baseline.
- **Why:** SSH keys, port forwarding rules and DNS servers never reach the homelab logs or mail.
- **Cost:** The alert names the setting, not the new value; look in the router UI.
- **Status:** active

## One read-only router command for the agent and the checks
- **Chosen:** `router.COMMAND` reads leases, nicknames, ARP, setting hashes, firmware state and interface counters in one call. The agent uses the first three parts.
- **Not chosen:** A second router key with its own forced command. Why: one more key to manage, for the same read-only access.
- **Status:** active

## Weekly mail from the script, alerts through monit
- **Chosen:** Hourly problems are one log line that monit matches and mails. The weekly summary is sent by `check.py` with smtplib, because monit only mails single matched lines.
- **Status:** active

## Not done
- Check the public IP in Shodan InternetDB. Why: the public IP changes every night, so its data often belongs to the IP's previous user. Port forwarding, UPnP and WAN admin are watched on the router instead.
- AdGuard Safe Browsing alerts for malware domains. Why: Safe Browsing is off, and the blocklists already block known malware domains.
- Automatic blocking without a person. It was tried and removed.

## The LLM reply is checked against a schema
- **Chosen:** `LlmDecision` in `llm_analyzer.py` describes the JSON that `prompt.txt` asks for. A reply with a missing key, a missing confidence, a bare-string item or an unknown decision value stops the run with an error, and nothing is blocked.
- **Not chosen:** Read the reply with `.get(key, [])` and turn bare strings into items. Why: a malformed reply then looked like "nothing to do" or lost its confidence without any error.
- **Status:** active
