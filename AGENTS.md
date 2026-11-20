# Agent Guidelines for nettopo

> Architecture, directory structure, configuration, and operational workflows will be documented here as the project develops.

---

## Development & Contribution Guidelines for AI Agents

1. **Plan Mode First (Only Execute When Ordered)**: Always operate in planning mode first. Present a structured plan, design, or proposed changes for user review. Do NOT execute changes, edit files, or apply configuration modifications until explicitly confirmed or ordered by the user.
2. **ALWAYS Make Atomic Commits**: Strictly **one feature or fix per commit**. Whenever a feature or fix is implemented and verified, commit it immediately rather than bundling multiple features or fixes into a single commit.
3. **Preserve Environment Flexibility & Secret Hygiene**: Do not hardcode credentials, tokens, hosts, or environment-specific settings. Use environment variables (`.env` with committed `.env.sample` templates) and never commit `.env` files, secrets, or local runtime data to git.
4. **Linting & Code Integrity**: Preserve all comments, configuration templates, and licensing headers when modifying files. Verify changes before committing.
5. **Keep Documentation in Sync**: Update this `AGENTS.md` as project architecture, configuration, and workflows are added or changed.
