//! Workspaces (virtual data rooms): directories, file management, activity.

use sendsafely_models::{Directory, DirectoryId, DirectorySummary, FileDetails, FileId, PackageId};
use sendsafely_protocol::endpoints::directory::{
    CreateDirectory, DeleteDirectory, GetDirectory, MoveDirectory, RenameDirectory,
};
use sendsafely_protocol::endpoints::file::{
    DeleteFile, GetFileHistory, GetFileInformation, MoveFile,
};
use sendsafely_protocol::endpoints::package::{ActivityLogPage, GetActivityLog};
use sendsafely_transport::Transport;

use crate::{Client, CreatePackageOptions, PackageHandle, Result};

/// Maximum directory depth walked by [`Client::workspace_tree`].
const MAX_DEPTH: usize = 32;

/// A directory and its subdirectories, loaded recursively.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirectoryTree {
    /// This directory (files and immediate subdirectory summaries).
    pub directory: Directory,
    /// Loaded subdirectories.
    pub children: Vec<Self>,
}

impl DirectoryTree {
    /// Total files in this subtree.
    #[must_use]
    pub fn file_count(&self) -> usize {
        self.directory.files.len() + self.children.iter().map(Self::file_count).sum::<usize>()
    }

    /// Total plaintext bytes in this subtree.
    #[must_use]
    pub fn total_size(&self) -> u64 {
        self.directory
            .files
            .iter()
            .map(|f| f.file_size)
            .sum::<u64>()
            + self.children.iter().map(Self::total_size).sum::<u64>()
    }
}

impl<T: Transport> Client<T> {
    /// Create a workspace.
    ///
    /// # Errors
    ///
    /// * See [`Client::create_package`]
    pub async fn create_workspace(&self, label: &str) -> Result<PackageHandle> {
        self.create_package(&CreatePackageOptions {
            workspace: true,
            label: Some(label.to_owned()),
            ..CreatePackageOptions::default()
        })
        .await
    }

    /// Load a directory's contents.
    ///
    /// # Errors
    ///
    /// * [`crate::Error`] for API or network failures
    pub async fn directory(
        &self,
        package_id: &PackageId,
        directory_id: &DirectoryId,
    ) -> Result<Directory> {
        self.call(&GetDirectory {
            package_id: package_id.clone(),
            directory_id: directory_id.clone(),
        })
        .await
    }

    /// Load a workspace's directory tree from `root` (recursively).
    ///
    /// # Errors
    ///
    /// * [`crate::Error`] for API or network failures
    pub async fn workspace_tree(
        &self,
        package_id: &PackageId,
        root: &DirectoryId,
    ) -> Result<DirectoryTree> {
        let mut stack: Vec<(DirectoryId, usize)> = vec![(root.clone(), 0)];
        let mut loaded: Vec<(DirectoryId, Directory, usize)> = Vec::new();
        while let Some((id, depth)) = stack.pop() {
            let dir = self.directory(package_id, &id).await?;
            if depth < MAX_DEPTH {
                for sub in &dir.sub_directories {
                    stack.push((sub.directory_id.clone(), depth + 1));
                }
            }
            loaded.push((id, dir, depth));
        }
        Ok(assemble(root, &mut loaded))
    }

    /// Create a subdirectory.
    ///
    /// # Errors
    ///
    /// * [`crate::Error`] for API or network failures
    pub async fn create_directory(
        &self,
        package_id: &PackageId,
        parent: &DirectoryId,
        name: &str,
    ) -> Result<DirectorySummary> {
        self.call_once(&CreateDirectory {
            package_id: package_id.clone(),
            parent_directory_id: parent.clone(),
            name: name.to_owned(),
        })
        .await
    }

    /// Rename a directory.
    ///
    /// # Errors
    ///
    /// * [`crate::Error`] for API or network failures
    pub async fn rename_directory(
        &self,
        package_id: &PackageId,
        directory_id: &DirectoryId,
        name: &str,
    ) -> Result<()> {
        self.call_once(&RenameDirectory {
            package_id: package_id.clone(),
            directory_id: directory_id.clone(),
            name: name.to_owned(),
        })
        .await
    }

    /// Delete a directory.
    ///
    /// # Errors
    ///
    /// * [`crate::Error`] for API or network failures
    pub async fn delete_directory(
        &self,
        package_id: &PackageId,
        directory_id: &DirectoryId,
    ) -> Result<()> {
        self.call(&DeleteDirectory {
            package_id: package_id.clone(),
            directory_id: directory_id.clone(),
        })
        .await
    }

    /// Move a directory under a new parent.
    ///
    /// # Errors
    ///
    /// * [`crate::Error`] for API or network failures
    pub async fn move_directory(
        &self,
        package_id: &PackageId,
        directory_id: &DirectoryId,
        new_parent: &DirectoryId,
    ) -> Result<()> {
        self.call_once(&MoveDirectory {
            package_id: package_id.clone(),
            source_directory_id: directory_id.clone(),
            target_directory_id: new_parent.clone(),
        })
        .await
    }

    /// Move a file into another directory.
    ///
    /// # Errors
    ///
    /// * [`crate::Error`] for API or network failures
    pub async fn move_file(
        &self,
        package_id: &PackageId,
        file_id: &FileId,
        target: &DirectoryId,
    ) -> Result<()> {
        self.call_once(&MoveFile {
            package_id: package_id.clone(),
            target_directory_id: target.clone(),
            file_id: file_id.clone(),
        })
        .await
    }

    /// Delete a file. For regular packages pass the package root directory.
    ///
    /// # Errors
    ///
    /// * [`crate::Error`] for API or network failures
    pub async fn delete_file(
        &self,
        package_id: &PackageId,
        directory_id: &DirectoryId,
        file_id: &FileId,
    ) -> Result<()> {
        self.call(&DeleteFile {
            package_id: package_id.clone(),
            directory_id: directory_id.clone(),
            file_id: file_id.clone(),
        })
        .await
    }

    /// Detailed file information (versions, uploader).
    ///
    /// # Errors
    ///
    /// * [`crate::Error`] for API or network failures
    pub async fn file_details(
        &self,
        package_id: &PackageId,
        directory_id: Option<&DirectoryId>,
        file_id: &FileId,
    ) -> Result<FileDetails> {
        self.call(&GetFileInformation {
            package_id: package_id.clone(),
            directory_id: directory_id.cloned(),
            file_id: file_id.clone(),
        })
        .await
    }

    /// A file's download history (raw server records).
    ///
    /// # Errors
    ///
    /// * [`crate::Error`] for API or network failures
    pub async fn file_history(
        &self,
        package_id: &PackageId,
        file_id: &FileId,
    ) -> Result<Vec<serde_json::Value>> {
        self.call(&GetFileHistory {
            package_id: package_id.clone(),
            file_id: file_id.clone(),
        })
        .await
    }

    /// One page (10 rows) of workspace activity.
    ///
    /// # Errors
    ///
    /// * [`crate::Error`] for API or network failures
    pub async fn activity_log(
        &self,
        package_id: &PackageId,
        row_index: u64,
    ) -> Result<ActivityLogPage> {
        self.call_once(&GetActivityLog {
            package_id: package_id.clone(),
            row_index,
        })
        .await
    }
}

fn assemble(id: &DirectoryId, loaded: &mut Vec<(DirectoryId, Directory, usize)>) -> DirectoryTree {
    let index = loaded.iter().position(|(d, _, _)| d == id);
    let (directory, children_ids) = index.map_or_else(
        || (Directory::default(), Vec::new()),
        |i| {
            let (_, dir, _) = loaded.swap_remove(i);
            let ids: Vec<DirectoryId> = dir
                .sub_directories
                .iter()
                .map(|s| s.directory_id.clone())
                .collect();
            (dir, ids)
        },
    );
    let mut children = Vec::with_capacity(children_ids.len());
    for child in &children_ids {
        if loaded.iter().any(|(d, _, _)| d == child) {
            children.push(assemble(child, loaded));
        }
    }
    DirectoryTree {
        directory,
        children,
    }
}
