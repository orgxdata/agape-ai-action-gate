# Contributing to AGAPE

You can start with a question, a correction, or an experiment. If you’re building something for your own use, feel free to keep developing it in your fork.

## Where to start

The [demo registry](prototype/agape.py) defines five fictional assets. Try adding an example that compares two sessions with the same permissions but different read histories. A short explanation of the difference is useful even without a code change.

For small fixes, feel free to send a pull request directly. For a larger change, [open an issue](https://github.com/orgxdata/agape-ai-action-gate/issues) if you’d like feedback before you invest time in it.

## Send a change

1. [Fork the repository](https://github.com/orgxdata/agape-ai-action-gate/fork) and create a branch for your change.
2. Keep the change focused. If it changes behavior, add a small example or test that shows what should happen.
3. Check the result locally. For documentation edits, preview the Markdown and check the links or commands you changed.
4. [Open a pull request](https://github.com/orgxdata/agape-ai-action-gate/compare) from your branch to `orgxdata/agape-ai-action-gate` on `main`. Describe what changed, why it helps, and what you checked. Mention anything you couldn’t run.

## Local checks

Start at the repository root in Bash. Use the Python version listed in the [README](README.md).

```bash
cd prototype
python -m unittest discover -s tests -v
```

For a demo change, run `python agape.py` from `prototype/` and compare the decision sequence with the README. Each run replaces the local demo audit file.

## Report a problem

For ordinary bugs, include the smallest example that reproduces the problem, what you expected, and what happened. Include the operating system and Python version when relevant.

Use fictional assets and in-memory operations. Keep live services, credentials, and real records out of examples. For a rule change, explain which proposals should pass, which should stop, and what the audit should record.

Keep sensitive security reports out of public issues and pull requests. See [the security guidance](SECURITY.md) for sensitive reports.

[Back to the README](README.md) · [MIT License](LICENSE)
