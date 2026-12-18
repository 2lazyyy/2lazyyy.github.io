import rss from "@astrojs/rss";
import { getCollection } from "astro:content";
import { getPostUrl } from "../utils/post-folders";

export async function GET(context) {
  const posts = await getCollection("blog", ({ data }) => {
    return data.draft !== true;
  });

  const sorted = posts.sort(
    (a, b) =>
      b.data.pubDate.valueOf() -
      a.data.pubDate.valueOf()
  );

  return rss({
    title: "2lazy",
    description:
      "Cybersecurity, programming, Linux, networking and homelabbing.",
    site: context.site,
    items: sorted.map((post) => ({
      title: post.data.title,
      description: post.data.description,
      pubDate: post.data.pubDate,
      link: `${getPostUrl(post)}/`,
    })),
  });
}