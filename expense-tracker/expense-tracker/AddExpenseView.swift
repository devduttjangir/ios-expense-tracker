import OSLog
import SwiftUI
import SwiftData

struct AddExpenseView: View {
    @Environment(\.modelContext) private var modelContext
    @Environment(\.dismiss) private var dismiss
    @State private var draft = ExpenseDraft()
    @State private var saveFailed = false
    @State private var isSaving = false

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
                        .disabled(!draft.isValid() || isSaving)
                }
            }
        }
    }

    private func save() {
        // A fast double tap must not insert the same expense twice while the sheet is still dismissing.
        guard !isSaving, let expense = draft.makeExpense() else { return }
        isSaving = true
        modelContext.insert(expense)
        do {
            try modelContext.save()
            dismiss()
        } catch {
            Self.logger.error("AddExpense save failed: \(error.localizedDescription, privacy: .public)")
            modelContext.delete(expense)
            isSaving = false
            saveFailed = true
        }
    }
}

#Preview {
    AddExpenseView()
        .modelContainer(for: Expense.self, inMemory: true)
}
