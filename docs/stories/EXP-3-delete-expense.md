# EXP-3: Delete an expense

As a user, I want to delete an expense from the list, so I can remove entries I added by mistake.

## Summary
Users can swipe a row in the expense list to delete it. The total in the header updates, the deletion is
saved so it survives a relaunch, and if saving fails the expense stays in the list and an alert explains
what happened. The delete logic lives in `ModelContext.deleteExpenses(_:)` so it can be tested without UI.

## Acceptance criteria
The story text was drafted from the title only (assumption EXP-3-A5). Please confirm or correct these.

| # | Criterion | Implemented | Tested | Notes |
|---|-----------|-------------|--------|-------|
| 1 | Swiping a row offers Delete, and confirming removes that expense | ✅ `ExpenseListView.swift:26` | ⚠️ logic only | `ExpenseDeletionTests.swift:30`; the swipe gesture itself has no UI test |
| 2 | The header total excludes the deleted expense | ✅ `ExpenseListView.swift:28` (derived from `@Query`) | ✅ | `ExpenseDeletionTests.swift:51` |
| 3 | The deletion is persisted | ✅ `ExpenseDeletion.swift:15` | ✅ | `ExpenseDeletionTests.swift:40` |
| 4 | Deleting the only expense shows the empty state | ✅ `ExpenseListView.swift:18` (existing branch) | ⚠️ logic only | `ExpenseDeletionTests.swift:67` checks an empty store and a zero total, not the rendered view |
| 5 | A failed save keeps the expense, shows an alert and logs the error | ✅ `ExpenseListView.swift:51` | ⚠️ logic only | `ExpenseDeletionTests.swift:101` covers rollback and the throw; the alert and log call are not asserted |
| 6 | Deleting one expense never removes another | ✅ `ExpenseDeletion.swift:12` | ✅ | `ExpenseDeletionTests.swift:30`, `:79` |

## Design decisions
| Decision | Rationale | Alternatives considered |
|----------|-----------|-------------------------|
| Delete logic in a `ModelContext` extension taking a `save` closure | Lets tests force a save failure at the boundary we do not own, without a mocking library | Doing it inline in the view (untestable); a protocol-based store (more code than the story needs) |
| Roll back on a failed save | The list always matches the store | Leaving the pending delete in the context (the row would vanish, then reappear after relaunch) |
| Alert and `Logger` on failure | Matches `AddExpenseView.swift:60` | Silent failure (violates the project's error-handling standard) |

## Files
- **New:** `expense-tracker/expense-tracker/ExpenseDeletion.swift`: delete, save, roll back on failure.
- **Modified:** `expense-tracker/expense-tracker/ExpenseListView.swift`: `.onDelete`, failure alert, logger.
- **New:** `expense-tracker/expense-trackerTests/ExpenseDeletionTests.swift`: 7 Swift Testing tests.

## Testing
- New tests: 7, all passing.
- Full suite: 30 tests in 4 suites, all passing.
- Build: succeeded.
- Lint: skipped, `commands.lint` is empty.
- Regression tests: none needed, no bug was fixed.

## Assumptions
- **EXP-3-A1:** No confirmation dialog, because swipe is already deliberate. (`ExpenseListView.swift:25`)
- **EXP-3-A2:** No undo. (`ExpenseListView.swift:25`)
- **EXP-3-A3:** Swipe-to-delete only, with no Edit mode or multi-select. (`ExpenseListView.swift:25`)
- **EXP-3-A4:** A failed delete is rolled back. (`ExpenseDeletion.swift:6`)
- **EXP-3-A5:** The acceptance criteria above were drafted from the title, not taken from a story.

## Unresolved issues
- **Test gap (medium):** the view wiring for AC 1, 4 and 5 has no UI test; only the delete logic is tested. Recommendation: add a UI test target if view behaviour should be covered.

## Next steps
Run `/review-code`, then `/open-pr`.
