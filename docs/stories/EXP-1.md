# EXP-1 Report: Add and list expenses

## 1. Summary
The app now shows a list of expenses (newest first) with a running total. Users add an expense with a title, amount and date from a form that blocks saving until the input is valid, including amounts finer than the currency allows. Expenses are saved explicitly to the on-device store and survive relaunch. The logic is unit tested; the screens themselves have no automated UI tests yet.

Paths below are relative to `expense-tracker/expense-tracker/` (source) and `expense-tracker/expense-trackerTests/` (tests).

## 2. Requirements and acceptance criteria

| # | Criterion | Implemented | Tested | Notes |
|---|-----------|-------------|--------|-------|
| 1 | List newest first with title, amount, date | `ExpenseListView.swift:5`, `:40-56`, `Expense.swift:22-26` | Partial: `ExpenseTests.swift:145`, `:156` | Sort and same-date tie-break tested; row rendering not |
| 2 | Empty state "No expenses yet" | `ExpenseListView.swift:13` | No | View only |
| 3 | Add button opens form (title, amount, date = today) | `ExpenseListView.swift:30`, `:34`, `AddExpenseView.swift:16-19`, `ExpenseDraft.swift:7` | No | View only |
| 4 | Save disabled unless title non-blank and amount > 0 | `AddExpenseView.swift:35`, `ExpenseDraft.swift:33` | Yes: `ExpenseTests.swift:30-117` | Includes precision, scientific notation, currency rules |
| 5 | Persists across relaunch | `AddExpenseView.swift:45-47`, `MyApp.swift:9` | Partial: `ExpenseTests.swift:168` | Store round-trip, not a real relaunch |
| 6 | Header shows total | `ExpenseListView.swift:21` | Partial: `ExpenseTests.swift:121-137` | Sum tested; header display not |

## 3. Design decisions
- **SwiftData `@Model` for persistence.** Matches assumption A1. Alternative: a Codable JSON file, rejected as more manual work.
- **Validation in a separate `ExpenseDraft` struct.** Keeps rules testable without views.
- **Strict amount parsing.** `Decimal(string:)` accepts a numeric prefix ("12abc" reads as 12), and `NumberFormatter` accepts scientific notation ("1e5" reads as 100000). Input is limited to digits, the locale's separators and a minus sign before parsing.
- **Amounts must fit the currency's decimal places** (`ExpenseDraft.swift:41`). Otherwise 0.004 would be saved but displayed as $0.00, and the rows would not add up to the total.
- **Explicit `modelContext.save()`** with a double-tap guard (`isSaving`), a logged error and an alert (`AddExpenseView.swift:47-54`), instead of relying on autosave.
- **`createdAt` tie-breaker** so expenses on the same date keep a stable order (`Expense.swift:12`, `:22-26`).
- **Locale injected into parsing functions** so tests are deterministic.
- **Allowed input characters come from the formatter's own symbols** (locale digits, separators, minus sign), so locales such as Arabic still work (`ExpenseDraft.swift:23-27`).

## 4. Files
Created (`expense-tracker/expense-tracker/`): `Expense.swift`, `ExpenseDraft.swift`, `ExpenseListView.swift`, `AddExpenseView.swift`.
Created (`expense-tracker/expense-trackerTests/`): `ExpenseTests.swift` (23 Swift Testing tests).
Modified: `MyApp.swift` (model container), `ContentView.swift` (shows `ExpenseListView`).

## 5. Testing
- Build (`commands.build`): passed.
- Tests (`commands.test`): passed. 23 new tests, plus the 2 existing XCTest template tests.
- Lint: skipped, `commands.lint` is empty.
- Regression tests for review findings: `ExpenseTests.swift:66` (amount finer than currency), `:61` (scientific notation, found by a new test and fixed in code), `:156` (same-date ordering).

## 6. Assumptions
- A1: SwiftData is used for persistence (`Expense.swift:4`).
- A2: `Decimal` amounts in one currency, formatted with the device locale's currency, falling back to USD (`Expense.swift:5`).
- A3: New tests use Swift Testing, not XCTest (`ExpenseTests.swift:22`).
- A4: Amount text is parsed using the device locale (`ExpenseDraft.swift`).
- A5: Home screen uses a `NavigationStack`, with the Add button in the toolbar and the form in a sheet (`ExpenseListView.swift:9`).

## 7. Unresolved issues
- **Test gap (Medium):** AC2 and AC3 have no automated test, and AC1, AC5 and AC6 only partly. The project has no UI test target. Recommendation: add a UI test target or snapshot tests in a follow-up.
- **Save-failure path untested (Low):** the alert in `AddExpenseView.swift` is not covered; forcing a store write failure needs a test seam. Recommendation: inject the save step if this matters.
- **Follow-ups from the second review (Low):** the draft date keeps its time of day, so the `createdAt` tie-break rarely applies; `isValid()` builds several `NumberFormatter`s per keystroke; display currency and validation precision come from different sources for a locale with no currency.
- **Branch base:** the branch was created from local `main`, which is one commit ahead of `origin/main` (`c439196`, the story and config commit). That commit goes out with the PR.

## 8. Next steps
Run `/review-code` again, then `/open-pr`.
