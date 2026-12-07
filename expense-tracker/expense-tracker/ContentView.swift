import SwiftUI
import SwiftData

struct ContentView: View {
    var body: some View {
        ExpenseListView()
    }
}

#Preview {
    ContentView()
        .modelContainer(for: Expense.self, inMemory: true)
}
