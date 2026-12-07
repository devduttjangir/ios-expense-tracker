import Foundation

/// Form state for a new expense, with validation.
struct ExpenseDraft {
    var title = ""
    var amountText = ""
    var date = Date()

    /// Parses the amount text strictly in the given locale.
    /// Returns nil for empty or non-numeric text.
    // ASSUMPTION: A4 - amount text is parsed using the device locale.
    func parsedAmount(locale: Locale = .current) -> Decimal? {
        let text = amountText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty else { return nil }
        let formatter = NumberFormatter()
        formatter.locale = locale
        formatter.numberStyle = .decimal
        formatter.generatesDecimalNumbers = true
        formatter.isLenient = false
        // NumberFormatter accepts scientific notation ("1e5" reads as 100000), so only digits (ASCII and the
        // locale's own), the locale's decimal and grouping separators, and minus signs are allowed through.
        let localizedDigits = (0...9).compactMap { formatter.string(from: NSNumber(value: $0)) }.joined()
        let allowed = Set(
            formatter.decimalSeparator + formatter.groupingSeparator + formatter.minusSign
                + "-0123456789" + localizedDigits
        )
        guard text.allSatisfy({ allowed.contains($0) }) else { return nil }
        return formatter.number(from: text)?.decimalValue
    }

    /// True when the title is not blank and the amount is a number greater than zero
    /// that uses no more decimal places than the locale's currency allows.
    func isValid(locale: Locale = .current) -> Bool {
        let hasTitle = !title.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        guard hasTitle, let amount = parsedAmount(locale: locale) else { return false }
        return amount > 0 && fitsCurrencyPrecision(amount, locale: locale)
    }

    /// Amounts finer than the currency's fraction digits would display rounded
    /// while being stored exactly, so the list rows and the total could disagree.
    private func fitsCurrencyPrecision(_ amount: Decimal, locale: Locale) -> Bool {
        let formatter = NumberFormatter()
        formatter.locale = locale
        formatter.numberStyle = .currency
        var exact = amount
        var rounded = Decimal()
        NSDecimalRound(&rounded, &exact, formatter.maximumFractionDigits, .plain)
        return rounded == amount
    }

    /// Builds an expense from valid input; nil when the draft is invalid.
    func makeExpense(locale: Locale = .current) -> Expense? {
        guard isValid(locale: locale), let amount = parsedAmount(locale: locale) else { return nil }
        return Expense(
            title: title.trimmingCharacters(in: .whitespacesAndNewlines),
            amount: amount,
            date: date
        )
    }
}
