export interface Project {
  title: string;
  description: string;
  tags: string[];
  url?: string;
}

// Edit this list to showcase your projects.
export const projects: Project[] = [
  {
    title: "Korea & Japan Trip",
    description:
      "I went on vacation and Qwen4 Max (& a little bit me) build this presentation",
    tags: ["slides"],
    url: "http://cedrikewers.com/static/krjpslide"
  },
  {
    title: "XPlanar Pizza Service",
    description: "This was a task during the Studium",
    tags: ["game"],
    url: "https://xplanar.cedrikewers.com/"
  },
  {
    title: "Tres",
    description: "Uno i built in PHP very badly during summer break back in school",
    tags: ["game"],
    url: "https://cedrikewers.com/tres"
  }
];
