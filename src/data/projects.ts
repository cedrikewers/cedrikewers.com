export interface Project {
  title: string;
  description: string;
  tags: string[];
  url?: string;
}

// Edit this list to showcase your projects.
export const projects: Project[] = [
  {
    title: "project one",
    description:
      "A short description of what this project does and why it exists. Replace me.",
    tags: ["placeholder"],
  },
  {
    title: "project two",
    description:
      "Another project summary. Keep it to a sentence or two so the grid stays tidy.",
    tags: ["placeholder"],
  },
  {
    title: "project three",
    description:
      "Add a url field to make the card link out to a live demo or repository.",
    tags: ["placeholder"],
  },
];
