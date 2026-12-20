import Observation
import SwiftUI

/// The current service's profile and notes. Switching service fetches a token
/// for the new one by token exchange: no new sign-in.
@MainActor
@Observable
final class ServiceStore {
    private(set) var profile: Profile?
    private(set) var notes: [String] = []
    private(set) var isLoading = false
    var error: String?
    private let app: AppCoordinator

    init(app: AppCoordinator) {
        self.app = app
    }

    func load() async {
        guard let service = app.currentService else { return }
        isLoading = true
        defer { isLoading = false }
        do {
            _ = try await app.tokens.switchTo(service.resource)
            profile = try await app.api.get(service.profileURL, resource: service.resource, as: Profile.self)
            notes = try await app.api.get(service.notesURL, resource: service.resource, as: NotesResponse.self).notes
            error = nil
        } catch {
            profile = nil
            notes = []
            self.error = error.localizedDescription
        }
    }

    func add(_ text: String) async {
        guard let service = app.currentService else { return }
        do {
            notes = try await app.api.send("POST", service.notesURL, form: [("text", text)], resource: service.resource, as: NotesResponse.self).notes
        } catch {
            self.error = error.localizedDescription
        }
    }

    func saveProfile(displayName: String, bio: String) async {
        guard let service = app.currentService else { return }
        do {
            profile = try await app.api.send("PATCH", service.profileURL, form: [("display_name", displayName), ("bio", bio)],
                                             resource: service.resource, as: Profile.self)
        } catch {
            self.error = error.localizedDescription
        }
    }
}

struct HomeView: View {
    @Bindable var app: AppCoordinator
    @State private var store: ServiceStore
    @State private var newNote = ""
    @State private var editing = false

    init(app: AppCoordinator) {
        self.app = app
        _store = State(initialValue: ServiceStore(app: app))
    }

    var body: some View {
        NavigationStack {
            List {
                if let error = store.error {
                    Text(error).foregroundStyle(.red)
                }
                if let profile = store.profile {
                    Section {
                        VStack(alignment: .leading, spacing: 4) {
                            Text(profile.displayName).font(.title2.bold())
                            if !profile.bio.isEmpty { Text(profile.bio).foregroundStyle(.secondary) }
                            Text("Account \(profile.sub)").font(.caption).foregroundStyle(.secondary)
                        }
                        Button("Edit profile for \(profile.serviceName)") { editing = true }
                    } header: {
                        Text("Your profile here")
                    } footer: {
                        Text("Same account in every service, a separate profile in each.")
                    }
                }
                Section("Notes") {
                    ForEach(store.notes, id: \.self) { Text($0) }
                    HStack {
                        TextField("New note", text: $newNote)
                        Button("Add") {
                            let text = newNote
                            newNote = ""
                            Task { await store.add(text) }
                        }
                        .disabled(newNote.trimmingCharacters(in: .whitespaces).isEmpty)
                    }
                }
                Section {
                    Text(app.tokens.lastEvent).font(.caption).foregroundStyle(.secondary)
                }
            }
            .overlay { if store.isLoading { ProgressView() } }
            .refreshable { await store.load() }
            .navigationTitle(app.currentService?.name ?? "Notes")
            .toolbar {
                Menu {
                    Picker("Service", selection: $app.currentService) {
                        ForEach(app.services) { Text($0.name).tag(Optional($0)) }
                    }
                } label: {
                    Label("Switch service", systemImage: "arrow.left.arrow.right")
                }
            }
            .task(id: app.currentService) { await store.load() }
            .sheet(isPresented: $editing) {
                if let profile = store.profile {
                    EditProfileSheet(profile: profile) { name, bio in Task { await store.saveProfile(displayName: name, bio: bio) } }
                }
            }
        }
    }
}

private struct EditProfileSheet: View {
    let profile: Profile
    let onSave: (String, String) -> Void
    @State private var name: String
    @State private var bio: String
    @Environment(\.dismiss) private var dismiss

    init(profile: Profile, onSave: @escaping (String, String) -> Void) {
        self.profile = profile
        self.onSave = onSave
        _name = State(initialValue: profile.displayName)
        _bio = State(initialValue: profile.bio)
    }

    var body: some View {
        NavigationStack {
            Form {
                TextField("Display name", text: $name)
                TextField("Bio", text: $bio, axis: .vertical)
            }
            .navigationTitle(profile.serviceName)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Save") {
                        onSave(name, bio)
                        dismiss()
                    }
                    .disabled(name.isEmpty)
                }
            }
        }
    }
}
