import Foundation
import SwiftData
import Testing
@testable import expense_tracker

private let fixedDate = Date(timeIntervalSince1970: 1_700_000_000)

private struct SaveFailure: Error {}

private func makeContext() throws -> ModelContext {
    let configuration = ModelConfiguration(isStoredInMemoryOnly: true)
    let container = try ModelContainer(for: Expense.self, configurations: configuration)
    return ModelContext(container)
}

private func insert(_ titles: [String], amount: Decimal = 1, into context: ModelContext) throws -> [Expense] {
    let expenses = titles.map { Expense(title: $0, amount: amount, date: fixedDate) }
    expenses.forEach(context.insert)
    try context.save()
    return expenses
}

private func fetchTitles(_ context: ModelContext) throws -> [String] {
    try context.fetch(FetchDescriptor<Expense>(sortBy: [SortDescriptor(\Expense.title)])).map(\.title)
}

@MainActor
@Suite("Expense deletion")
struct ExpenseDeletionTests {
    @Test("deleting one expense removes only that expense")
    func deletesOnlyTheChosenExpense() throws {
        let context = try makeContext()
        let expenses = try insert(["A", "B", "C"], into: context)

        try context.deleteExpenses([expenses[1]])

        #expect(try fetchTitles(context) == ["A", "C"])
    }

    @Test("the deletion is saved to the store")
    func deletionIsPersisted() throws {
        let context = try makeContext()
        let expenses = try insert(["A", "B"], into: context)

        try context.deleteExpenses([expenses[0]])

        #expect(!context.hasChanges)
        #expect(try fetchTitles(context) == ["B"])
    }

    @Test("the total excludes a deleted expense")
    func totalExcludesDeletedExpense() throws {
        let context = try makeContext()
        let expenses = [
            Expense(title: "A", amount: Decimal(string: "0.1", locale: Locale(identifier: "en_US")) ?? .nan, date: fixedDate),
            Expense(title: "B", amount: Decimal(string: "0.2", locale: Locale(identifier: "en_US")) ?? .nan, date: fixedDate)
        ]
        expenses.forEach(context.insert)
        try context.save()

        try context.deleteExpenses([expenses[0]])

        let remaining = try context.fetch(FetchDescriptor<Expense>())
        #expect(remaining.totalAmount == Decimal(string: "0.2", locale: Locale(identifier: "en_US")))
    }

    @Test("deleting the only expense leaves an empty store with a zero total")
    func deletingLastExpenseEmptiesTheStore() throws {
        let context = try makeContext()
        let expenses = try insert(["Only"], amount: 5, into: context)

        try context.deleteExpenses(expenses)

        let remaining = try context.fetch(FetchDescriptor<Expense>())
        #expect(remaining.isEmpty)
        #expect(remaining.totalAmount == 0)
    }

    @Test("deleting several expenses at once removes all of them")
    func deletesSeveralExpenses() throws {
        let context = try makeContext()
        let expenses = try insert(["A", "B", "C"], into: context)

        try context.deleteExpenses([expenses[0], expenses[2]])

        #expect(try fetchTitles(context) == ["B"])
    }

    @Test("deleting nothing changes nothing and does not save")
    func deletingNothingIsANoOp() throws {
        let context = try makeContext()
        _ = try insert(["A"], into: context)
        var saveCalls = 0

        try context.deleteExpenses([]) { _ in saveCalls += 1 }

        #expect(saveCalls == 0)
        #expect(try fetchTitles(context) == ["A"])
    }

    @Test("a failed save throws and keeps the expense")
    func failedSaveThrowsAndKeepsExpense() throws {
        let context = try makeContext()
        let expenses = try insert(["A", "B"], into: context)

        #expect(throws: SaveFailure.self) {
            try context.deleteExpenses([expenses[0]]) { _ in throw SaveFailure() }
        }

        #expect(try fetchTitles(context) == ["A", "B"])
        #expect(!context.hasChanges)
    }
}
