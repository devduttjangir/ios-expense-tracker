import SwiftUI
import SwiftData

struct ExpenseListView: View {
    @Query(sort: Expense.newestFirst) private var expenses: [Expense]
    @State private var isAddingExpense = false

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
