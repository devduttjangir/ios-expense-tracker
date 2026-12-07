import SwiftData

extension ModelContext {
    /// Deletes the given expenses and saves. If saving fails, the pending deletion is rolled back so the
    /// context matches the store, and the error is rethrown. Deleting nothing is a no-op.
    // ASSUMPTION: EXP-3-A4 - a failed delete is rolled back, so the list never shows a state the store does not have.
    func deleteExpenses(
        _ expenses: [Expense],
        save: (ModelContext) throws -> Void = { try $0.save() }
    ) throws {
        guard !expenses.isEmpty else { return }
        for expense in expenses {
            delete(expense)
        }
        do {
            try save(self)
        } catch {
            rollback()
            throw error
        }
    }
}
