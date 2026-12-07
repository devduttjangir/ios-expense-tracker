import Foundation
import SwiftData
import Testing
@testable import expense_tracker

private let usLocale = Locale(identifier: "en_US")
private let germanLocale = Locale(identifier: "de_DE")
private let japaneseLocale = Locale(identifier: "ja_JP")
private let arabicIndicLocale = Locale(identifier: "ar_SA@numbers=arab")
private let fixedDate = Date(timeIntervalSince1970: 1_700_000_000)

private func makeContext() throws -> ModelContext {
    let configuration = ModelConfiguration(isStoredInMemoryOnly: true)
    let container = try ModelContainer(for: Expense.self, configurations: configuration)
    return ModelContext(container)
}

private func decimal(_ text: String) -> Decimal {
    Decimal(string: text, locale: usLocale) ?? .nan
}

// ASSUMPTION: A3 - new tests use Swift Testing rather than XCTest.
@MainActor
@Suite("ExpenseDraft validation")
struct ExpenseDraftValidationTests {
    private func draft(title: String, amount: String) -> ExpenseDraft {
        ExpenseDraft(title: title, amountText: amount, date: fixedDate)
    }

    @Test("accepts a title with a positive amount")
    func acceptsTitleAndPositiveAmount() {
        #expect(draft(title: "Lunch", amount: "12.50").isValid(locale: usLocale))
    }

    @Test("accepts the smallest amount the currency allows")
    func acceptsSmallestPositiveAmount() {
        #expect(draft(title: "Gum", amount: "0.01").isValid(locale: usLocale))
    }

    @Test("accepts a very large amount")
    func acceptsVeryLargeAmount() {
        #expect(draft(title: "House", amount: "999999999999.99").isValid(locale: usLocale))
    }

    @Test("accepts a grouped amount like 1,234.50")
    func acceptsGroupedAmount() {
        #expect(draft(title: "Rent", amount: "1,234.50").parsedAmount(locale: usLocale) == decimal("1234.5"))
    }

    @Test("rejects a blank title", arguments: ["", "   ", "\n\t"])
    func rejectsBlankTitle(title: String) {
        #expect(!draft(title: title, amount: "5").isValid(locale: usLocale))
    }

    @Test("rejects an amount that is not a positive number",
          arguments: ["", "   ", "0", "0.00", "-1", "-0.01", "abc", "12abc", "1.2.3"])
    func rejectsAmountThatIsNotPositiveNumber(amount: String) {
        #expect(!draft(title: "Lunch", amount: amount).isValid(locale: usLocale))
    }

    @Test("rejects scientific notation and non-finite values", arguments: ["1e5", "NaN", "∞", "Infinity"])
    func rejectsScientificAndNonFinite(amount: String) {
        #expect(!draft(title: "Lunch", amount: amount).isValid(locale: usLocale))
    }

    @Test("rejects an amount with more decimals than the currency allows (0.004 shows as $0.00)")
    func rejectsAmountFinerThanCurrency() {
        #expect(!draft(title: "Gum", amount: "0.004").isValid(locale: usLocale))
        #expect(!draft(title: "Gum", amount: "12.345").isValid(locale: usLocale))
    }

    @Test("accepts trailing zeros beyond the currency precision")
    func acceptsTrailingZeros() {
        #expect(draft(title: "Lunch", amount: "12.500").isValid(locale: usLocale))
    }

    @Test("uses the currency's own precision: yen has no decimals")
    func usesCurrencyPrecision() {
        #expect(draft(title: "Ramen", amount: "900").isValid(locale: japaneseLocale))
        #expect(!draft(title: "Ramen", amount: "900.5").isValid(locale: japaneseLocale))
    }

    @Test("parses a comma decimal in the German locale")
    func parsesCommaDecimalInGermanLocale() {
        #expect(draft(title: "Lunch", amount: "12,50").parsedAmount(locale: germanLocale) == decimal("12.5"))
    }

    @Test("rejects a misplaced grouping separator instead of reading a different amount")
    func rejectsMisplacedGroupingSeparator() {
        #expect(draft(title: "Lunch", amount: "12.50").parsedAmount(locale: germanLocale) == nil)
        #expect(draft(title: "Lunch", amount: "1,5").parsedAmount(locale: usLocale) == nil)
    }

    @Test("accepts the locale's own digits and decimal separator")
    func acceptsLocalizedDigits() {
        #expect(draft(title: "Lunch", amount: "١٢٫٥٠").isValid(locale: arabicIndicLocale))
    }

    @Test("parses 0.1 exactly, without binary rounding")
    func parsesAmountExactlyWithoutBinaryRounding() {
        #expect(draft(title: "Lunch", amount: "0.1").parsedAmount(locale: usLocale) == decimal("0.1"))
    }

    @Test("makeExpense trims the title and keeps the date")
    func makeExpenseTrimsTitleAndKeepsDate() throws {
        let expense = try #require(draft(title: "  Lunch  ", amount: "12.50").makeExpense(locale: usLocale))
        #expect(expense.title == "Lunch")
        #expect(expense.date == fixedDate)
        #expect(expense.amount == decimal("12.5"))
    }

    @Test("makeExpense returns nil for an invalid draft")
    func makeExpenseReturnsNilForInvalidDraft() {
        #expect(draft(title: "", amount: "12.50").makeExpense(locale: usLocale) == nil)
    }
}

@MainActor
@Suite("Expense totals")
struct ExpenseTotalTests {
    @Test("total is zero for no expenses")
    func totalIsZeroForNoExpenses() {
        #expect([Expense]().totalAmount == 0)
    }

    @Test("total of one expense is its amount")
    func totalOfOneExpenseIsItsAmount() {
        let expense = Expense(title: "A", amount: 7, date: fixedDate)
        #expect([expense].totalAmount == 7)
    }

    @Test("total sums decimals exactly (0.1 + 0.2 = 0.3)")
    func totalSumsDecimalsExactly() {
        let expenses = [
            Expense(title: "A", amount: decimal("0.1"), date: fixedDate),
            Expense(title: "B", amount: decimal("0.2"), date: fixedDate)
        ]
        #expect(expenses.totalAmount == decimal("0.3"))
    }
}

@MainActor
@Suite("Expense persistence")
struct ExpensePersistenceTests {
    @Test("fetches the newest expense first")
    func fetchesNewestExpenseFirst() throws {
        let context = try makeContext()
        context.insert(Expense(title: "Older", amount: 1, date: fixedDate))
        context.insert(Expense(title: "Newer", amount: 2, date: fixedDate.addingTimeInterval(86_400)))
        try context.save()

        let fetched = try context.fetch(FetchDescriptor<Expense>(sortBy: Expense.newestFirst))
        #expect(fetched.map(\.title) == ["Newer", "Older"])
    }

    @Test("orders expenses on the same date by creation time, newest first")
    func ordersSameDateByCreationTime() throws {
        let context = try makeContext()
        context.insert(Expense(title: "First", amount: 1, date: fixedDate, createdAt: fixedDate))
        context.insert(Expense(title: "Second", amount: 1, date: fixedDate, createdAt: fixedDate.addingTimeInterval(60)))
        context.insert(Expense(title: "Third", amount: 1, date: fixedDate, createdAt: fixedDate.addingTimeInterval(120)))
        try context.save()

        let fetched = try context.fetch(FetchDescriptor<Expense>(sortBy: Expense.newestFirst))
        #expect(fetched.map(\.title) == ["Third", "Second", "First"])
    }

    @Test("a saved expense is fetchable with its values")
    func savedExpenseIsFetchableWithItsValues() throws {
        let context = try makeContext()
        context.insert(Expense(title: "Lunch", amount: decimal("12.34"), date: fixedDate))
        try context.save()

        let fetched = try context.fetch(FetchDescriptor<Expense>())
        #expect(fetched.count == 1)
        #expect(fetched.first?.title == "Lunch")
        #expect(fetched.first?.amount == decimal("12.34"))
        #expect(fetched.first?.date == fixedDate)
    }

    @Test("an empty store fetches nothing")
    func emptyStoreFetchesNothing() throws {
        let context = try makeContext()
        #expect(try context.fetch(FetchDescriptor<Expense>()).isEmpty)
    }
}
