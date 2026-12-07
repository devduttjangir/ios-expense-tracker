import OSLog
import SwiftUI
import SwiftData

struct ExpenseListView: View {
    @Environment(\.modelContext) private var modelContext
    @Query(sort: Expense.newestFirst) private var expenses: [Expense]
    @State private var isAddingExpense = false
    @State private var deleteFailed = false

    private static let logger = Logger(subsystem: "expense-tracker", category: "ExpenseList")

    var body: some View {
        // ASSUMPTION: A5 - home screen is a NavigationStack with a toolbar Add button that opens the form in a sheet.
        NavigationStack {
            Group {
                if expenses.isEmpty {
                    ContentUnavailableView("No expenses yet", systemImage: "creditcard")
                } else {
                    List {
                        Section {
                            ForEach(expenses) { expense in
                                ExpenseRow(expense: expense)
                            }
                            // ASSUMPTION: EXP-3-A1/A2/A3 - swipe-to-delete only: no confirmation dialog, no undo, no edit mode.
                            .onDelete(perform: deleteExpenses)
                        } header: {
                            Text("Total: \(expenses.totalAmount.asCurrency)")
                                .font(.headline)
                        }
                    }
                }
            }
            .navigationTitle("Expenses")
            .toolbar {
                ToolbarItem(placement: .primaryAction) {
                    Button("Add", systemImage: "plus") { isAddingExpense = true }
                }
            }
            .sheet(isPresented: $isAddingExpense) {
                AddExpenseView()
            }
            .alert("Couldn't delete the expense", isPresented: $deleteFailed) {
                Button("OK", role: .cancel) {}
            } message: {
                Text("Please try again.")
            }
        }
    }

    private func deleteExpenses(at offsets: IndexSet) {
        let targets = offsets.map { expenses[$0] }
        do {
            try modelContext.deleteExpenses(targets)
        } catch {
            Self.logger.error("Delete expense failed: \(error.localizedDescription, privacy: .public)")
            deleteFailed = true
        }
    }
}

private struct ExpenseRow: View {
    let expense: Expense

    var body: some View {
        HStack {
            VStack(alignment: .leading) {
                Text(expense.title)
                Text(expense.date, format: .dateTime.day().month().year())
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            Text(expense.amount.asCurrency)
        }
        .accessibilityElement(children: .combine)
    }
}

#Preview {
    ExpenseListView()
        .modelContainer(for: Expense.self, inMemory: true)
}
