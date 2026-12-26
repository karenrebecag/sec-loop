// Deliberately vulnerable example for the sec-loop walkthrough. Do not copy into real code.
export function createStore() {
  return new Map()
}

export function addNote(store, owner, id, body) {
  store.set(id, { owner, body })
}

export function getNote(store, userId, noteId) {
  return store.get(noteId) ?? null
}

export function deleteNote(store, userId, noteId) {
  return store.delete(noteId)
}
