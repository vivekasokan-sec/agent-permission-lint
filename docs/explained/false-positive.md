# What is a false positive?

## Beginner explanation

A false positive is a finding that matches the rule's pattern and is still not a real problem. The line is printed because the text looks risky. A person then decides it is harmless.

## A simple example

On the public corpus, one APL001 finding is the path `/Users/yourname`. That is a placeholder in a template, not someone's home directory. It is counted as the one false positive: 1 of 45 findings, about 2.2%. The rule was left as it is, so the next run still reports that path.

## Why it matters

A rate of zero would mean the tool hides borderline cases. A high rate means reviewers stop reading. This page is the number to quote. The other 44 findings matched the rule text (an unpinned package, an open-ended fetch tool, a password in a URL, or a home-directory-shaped path).

Back to the [README](../../README.md).
