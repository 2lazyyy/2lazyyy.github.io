import type { CollectionEntry } from "astro:content";

export interface PostFolder {
  name: string;
  folders: PostFolder[];
  posts: CollectionEntry<"blog">[];
}

export function getPostSlug(post: Pick<CollectionEntry<"blog">, "id">): string {
  return post.id.slice(post.id.lastIndexOf("/") + 1);
}

export function getPostFolderNames(
  post: Pick<CollectionEntry<"blog">, "id" | "filePath">,
): string[] {
  const filePath = post.filePath?.replace(/\\/g, "/");
  if (filePath?.startsWith("posts/")) {
    return filePath.split("/").slice(1, -1);
  }

  return post.id.split("/").slice(0, -1);
}

export function getPostUrl(post: Pick<CollectionEntry<"blog">, "id">): string {
  return `/posts/${encodeURIComponent(getPostSlug(post))}`;
}

export function buildPostFolderTree(
  posts: CollectionEntry<"blog">[],
): PostFolder[] {
  const folders: PostFolder[] = [];

  for (const post of posts) {
    const segments = getPostFolderNames(post);
    let currentLevel = folders;
    let parentFolder: PostFolder | undefined;

    for (const name of segments) {
      let folder = currentLevel.find((item) => item.name === name);

      if (!folder) {
        folder = { name, folders: [], posts: [] };
        currentLevel.push(folder);
      }

      parentFolder = folder;
      currentLevel = folder.folders;
    }

    if (parentFolder) {
      parentFolder.posts.push(post);
    } else {
      let rootFolder = folders.find((item) => item.name === "Posts");
      if (!rootFolder) {
        rootFolder = { name: "Posts", folders: [], posts: [] };
        folders.push(rootFolder);
      }
      rootFolder.posts.push(post);
    }
  }

  const sortFolders = (level: PostFolder[]) => {
    level.sort((first, second) => first.name.localeCompare(second.name));
    for (const folder of level) {
      folder.posts.sort((first, second) =>
        first.data.title.localeCompare(second.data.title),
      );
      sortFolders(folder.folders);
    }
  };

  sortFolders(folders);
  return folders;
}
