import Foundation
import SwiftData

// ASSUMPTION: A1 - SwiftData is used for local persistence.
// ASSUMPTION: A2 - Amounts are `Decimal` values in a single currency.
@Model
final class Expense {
    var id: UUID
    var title: String
    var amount: Decimal
    var date: Date
    var createdAt: Date

    init(id: UUID = UUID(), title: String, amount: Decimal, date: Date, createdAt: Date = Date()) {
        self.id = id
        self.title = title
        self.amount = amount
        self.date = date
        self.createdAt = createdAt
    }

    /// Newest expense first; expenses on the same date are ordered by creation time, newest first.
    static let newestFirst = [
        SortDescriptor(\Expense.date, order: .reverse),
        SortDescriptor(\Expense.createdAt, order: .reverse)
    ]
}

extension Sequence where Element == Expense {
    /// Exact sum of all amounts; zero for an empty sequence.
    var totalAmount: Decimal {
        reduce(Decimal.zero) { $0 + $1.amount }
    }
}

extension Decimal {
    /// Formats an amount in the device locale's currency.
    // ASSUMPTION: A2 - the device locale's currency is used, falling back to USD.
    var asCurrency: String {
        formatted(.currency(code: Locale.current.currency?.identifier ?? "USD"))
    }
}
