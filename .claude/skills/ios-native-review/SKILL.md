---
name: ios-native-review
description: |
  iOS and Swift review expert for native SwiftUI + SwiftData apps. Use when
  reviewing a diff, branch or pull request that touches Swift files: views,
  models, async code, tests or user-facing controls. Routes to the Swift
  specialist skills that match the changed code and applies this project's
  checks (Decimal money, locale-aware parsing, visible save failures,
  accessibility, logging). Read-only: reports findings, never edits code.
  Do NOT use for non-Swift changes or for the QTS Clean Architecture skills.
---

# ios-native-review

Review the changed Swift code. Follow `rules/review-rubric.md` for severity, categories, the evidence
bar and the verdict. This skill adds what to look at. It does not change those rules. Do not edit code.

## Step 1: Find what changed

Get the changed files with `git diff --name-only <vcs.baseBranch>...HEAD` (or the PR's file list).
Keep only `*.swift`. If there are none, say "No Swift changes" and stop.

## Step 2: Run the specialist skills that match

Invoke each skill only when the diff matches. Tell it the changed files. Treat its output as candidate
findings, and verify each one against the code before keeping it.

| The diff contains | Invoke |
|-------------------|--------|
| `import SwiftUI`, `View`, `body` | `swiftui-pro` |
| `@Model`, `@Query`, `ModelContext`, `ModelContainer` | `swiftdata-pro` |
| `async`, `await`, `Task`, `actor`, `@MainActor`, `Sendable` | `swift-concurrency-pro` |
| `@Test`, `#expect`, files in the test target | `swift-testing-pro` |
| Buttons, forms, lists, alerts, custom controls | `accessibility-patterns` |

Never invoke the QTS or Clean Architecture skills (`qts-theme`, `di-module`, `feature-scaffold`,
`navigation-route`, `networking-layer`, and similar). This project does not use those layers.
If a listed skill is not installed, say so, mark that step skipped, and continue.

## Step 3: Apply the project checks

Run these yourself on the diff. Each has a failure condition.

1. **Money is `Decimal`.** Flag `Double` or `Float` used for an amount. Fails when a total can drift.
2. **Locale-aware parsing.** Flag `Decimal(string:)` or `Double(_:)` on user input. Use a `NumberFormatter` with the user's locale.
3. **Saves surface failure.** Flag `try?` or an empty `catch` around `modelContext.save()`. The user must see the failure.
4. **No force unwraps or `try!`** outside tests and previews.
5. **Accessibility.** Every interactive control has a label VoiceOver can read. Text uses Dynamic Type styles, not fixed sizes.
6. **Logging.** Use `Logger` (OSLog). Flag `print`. Flag a log that includes an amount or title at a non-private level.
7. **Tests use Swift Testing.** Flag new XCTest files. Flag tests that depend on the device locale or the current time.
8. **Assumptions.** Every `ASSUMPTION:` comment in the diff appears in the story report.

## Step 4: Report

Return findings in the format `/review-code` expects: severity, category, `file:line`, failure scenario, fix.
Add the source in brackets, for example `[swiftui-pro]` or `[project check 3]`.
Finish with one line: `Skills run: <list>` or `Skills run: none (no matching files)`.
