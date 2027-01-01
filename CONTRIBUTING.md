# Contributing

Bug reports and PRs are welcome. Small PRs on one topic are easiest to review.

- New API or a behavior change: open an issue first so we can agree on the shape.
- Add a test for what you change, and a line under `Unreleased` in `CHANGELOG.md`.
- Security problems: see `SECURITY.md`, don't open a public issue.

## Running the checks

JDK 17 is the oldest supported version. CI runs:

```sh
./gradlew build
```

If you change public API, run `./gradlew apiDump` and commit the updated `*/api/*.api` files.
