# Review checklist (iOS / Swift)

Applies in addition to `rules/review-rubric.md`.

1. If the diff contains any `*.swift` file, invoke the `ios-native-review` skill and include its findings
   in this review. Do not run it for non-Swift changes.
2. Keep the severity, evidence bar and verdict from the rubric. A finding you cannot show with `file:line`
   and a failure scenario is dropped.
3. End the review with the skill's `Skills run:` line. If that line is missing, the check did not run: say so.
