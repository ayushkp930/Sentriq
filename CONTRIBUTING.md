# Contributing

Start with [the operator guide](docs/WORKFLOWS.md). Keep sample records synthetic. Run the commands below from the repository root.

```sh
node test.js
python -B -m unittest test_monitor test_server test_docs
```

For a new parser, add a sanitized fixture, test the normalized event and verify that its original record remains accessible. For a scoring change, document the weight and include a normal activity control. For UI work, exercise all four overview cards, mobile navigation, keyboard access and the replay comparison.

Open a pull request describing the behavior change, verification steps and any new data retention. Include only demo screenshots. See [security guidance](SECURITY.md) before sharing a report.
