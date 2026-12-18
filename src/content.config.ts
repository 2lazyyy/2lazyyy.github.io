import { defineCollection } from "astro:content";
import { glob } from "astro/loaders";
import { z } from "astro/zod";

const blog = defineCollection({
  loader: glob({
    pattern: "**/*.md",
    base: "./posts",
  }),

  schema: z.preprocess(
    (value) => {
      if (!value || typeof value !== "object") return value;

      const data = value as Record<string, unknown>;

      return {
        ...data,
        description: data.description ?? data.title ?? "",
        pubDate: data.pubDate ?? data.date,
        author: data.author ?? "2lazy",
      };
    },
    z.object({
      title: z.string(),
      description: z.string(),
      pubDate: z.coerce.date(),
      updatedDate: z.coerce.date().optional(),
      tags: z.array(z.string()).default([]),
      author: z.string(),
      cover: z.string().optional(),
      draft: z.boolean().default(false),
    }),
  ),
});

export const collections = {
  blog,
};