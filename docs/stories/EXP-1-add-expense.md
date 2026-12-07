# EXP-1: Add and list expenses

As a user, I want to record an expense and see my expenses in a list, so I can track what I spend.

## Acceptance criteria
1. The home screen shows a list of expenses, newest first, each with title, amount and date.
2. An empty list shows "No expenses yet".
3. An "Add" button opens a form with title, amount and date (default today).
4. Save is disabled while the title is blank or the amount is not a number greater than 0.
5. A saved expense appears in the list and is still there after the app is relaunched (local persistence only).
6. The list header shows the total of all expenses.

## Out of scope
Edit, delete, categories, multi-currency, sync.

## Assumptions (to confirm)
- ASSUMPTION: Persistence uses SwiftData.
- ASSUMPTION: Amounts use `Decimal` in one currency, formatted with the device locale.
