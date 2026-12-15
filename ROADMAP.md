# Roadmap

The next three versions. Dates are not promises.

## 0.2.0

- Treat template home names such as `/Users/yourname` as a separate, lower severity, or require a real account segment. That was the one false positive in the 15 December 2026 corpus.
- Add the Goose and Continue files in the directory scan to the same regression set as the public corpus.

## 0.3.0

- A way to record a reviewed finding without editing the config, for files you do not own. In-file suppression stays the default for files you do own.
- Compare two reports and print only the new rule ids, so a pull request shows the delta.

## 0.4.0

- Optional digest check for container images when the user passes a local allowlist file. Still no call to a registry from the default command.
- Document a SARIF upload step for the host that will consume `results.sarif`.
