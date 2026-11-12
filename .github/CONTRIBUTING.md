# Contributing

Bug reports, test cases, new detections and pull requests are welcome.

## Changes and pull requests

Changes to detection rules should include regression tests. New detections should be tested against both code that should trigger the rule and code that should not.

Please keep changes focused and avoid introducing unnecessary false positives or weakening existing detection behavior.

## Commit messages

FXSEC uses [Conventional Commits](https://www.conventionalcommits.org/).

Use the following format:

```text
<type>[optional scope]: <description>
```

Common types include:

- `feat`: a new feature or detection.
- `fix`: a bug fix.
- `test`: adding or updating tests.
- `docs`: documentation changes.
- `refactor`: code changes that do not alter behavior.
- `perf`: performance improvements.
- `chore`: maintenance tasks.

Examples:

```text
feat(fxsec004): detect unguarded network callbacks
fix(fxsec003): handle shared script exposure
test(fxsec004): add callback regression cases
docs: update framework documentation
refactor(analyzer): simplify binding resolution
```

Keep commit messages short and describe what the change does.

## Before submitting

- Run the test suite.
- Include regression tests when changing detection behavior.
- Update documentation when necessary.
- Make sure your changes do not introduce unrelated modifications.
