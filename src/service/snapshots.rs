//! Local resolver snapshots for builds without a peer transport.
use crate::{Did, DocStore, Document};
use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};
use tokio::sync::Mutex;

pub struct Snapshots {
    root: PathBuf,
    writes: Mutex<()>,
}

fn filename(did: &Did) -> String {
    format!("{}.json", blake3::hash(did.to_string().as_bytes()))
}

impl Snapshots {
    pub fn open(root: &Path, docs: &DocStore) -> io::Result<Self> {
        fs::create_dir_all(root)?;
        let mut loaded = docs.lock();
        for item in fs::read_dir(root)? {
            let item = item?;
            if item.file_name() == "snapshot.tmp" || item.file_name() == "lost+found" {
                continue;
            }
            if !item.file_type()?.is_file()
                || item.path().extension().and_then(|s| s.to_str()) != Some("json")
            {
                return Err(io::Error::other(
                    "unrecognized resolver store; migrate existing data first",
                ));
            }
            let doc = Document::from_bytes(&fs::read(item.path())?).map_err(io::Error::other)?;
            if item.file_name() != std::ffi::OsString::from(filename(&doc.did)) {
                return Err(io::Error::other("snapshot DID does not match filename"));
            }
            loaded.insert(doc.did.clone(), doc);
        }
        Ok(Self {
            root: root.to_owned(),
            writes: Mutex::new(()),
        })
    }
    pub async fn persist(&self, docs: &DocStore, did: &Did) -> io::Result<()> {
        // Serialize before selecting the snapshot to prevent stale overwrites.
        let _guard = self.writes.lock().await;
        let doc = docs
            .lock()
            .get(did)
            .cloned()
            .ok_or_else(|| io::Error::other("missing document"))?;
        let root = self.root.clone();
        tokio::task::spawn_blocking(move || {
            let temp = root.join("snapshot.tmp");
            let mut out = fs::File::create(&temp)?;
            out.write_all(&doc.to_bytes().map_err(io::Error::other)?)?;
            out.sync_all()?;
            fs::rename(temp, root.join(filename(&doc.did)))?;
            fs::File::open(root)?.sync_all()
        })
        .await
        .map_err(io::Error::other)?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn restart_recovers_documents_and_refuses_unknown_stores() {
        let root = tempfile::tempdir().unwrap();
        let docs = DocStore::new();
        let store = Snapshots::open(root.path(), &docs).unwrap();
        let (doc, _) = Document::new("zTestKey").unwrap();
        let id = doc.did.clone();
        docs.lock().insert(id.clone(), doc);
        store.persist(&docs, &id).await.unwrap();
        let restored = DocStore::new();
        Snapshots::open(root.path(), &restored).unwrap();
        assert!(restored.lock().contains_key(&id));
        fs::create_dir(root.path().join("legacy")).unwrap();
        assert!(Snapshots::open(root.path(), &DocStore::new()).is_err());
    }
}
