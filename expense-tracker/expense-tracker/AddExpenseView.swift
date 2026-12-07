import OSLog
import SwiftUI
import SwiftData

struct AddExpenseView: View {
    @Environment(\.modelContext) private var modelContext
    @Environment(\.dismiss) private var dismiss
    @State private var draft = ExpenseDraft()
    @State private var saveFailed = false

    private static let logger = Logger(subsystem: "expense-tracker", category: "AddExpense")

    var body: some View {
        NavigationStack {
            Form {
                TextField("Title", text: $draft.title)
                TextField("Amount", text: $draft.amountText)
                    .keyboardType(.decimalPad)
                DatePicker("Date", selection: $draft.date, displayedComponents: .date)
            }
            .navigationTitle("New Expense")
            .navigationBarTitleDisplayMode(.inline)
            .alert("Couldn't save the expense", isPresented: $saveFailed) {
                Button("OK", role: .cancel) {}
            } message: {
                Text("Please try again.")
            }
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Cancel") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save", action: save)
                        .disabled(!draft.isValid())
                }
            }
        }
    }

    private func save() {
        guard let expense = draft.makeExpense() else { return }
        modelContext.insert(expense)
        do {
            try modelContext.save()
            dismiss()
        } catch {
            Self.logger.error("AddExpense save failed: \(error.localizedDescription, privacy: .public)")
            modelContext.delete(expense)
            saveFailed = true
        }
    }
}

#Preview {
    AddExpenseView()
        .modelContainer(for: Expense.self, inMemory: true)
}
