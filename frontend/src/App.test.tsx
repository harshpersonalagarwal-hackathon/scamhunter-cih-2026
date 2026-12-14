import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { App } from "./App";

describe("App", () => {
  it("renders the ScamHunter header and helpline footer", () => {
    render(<App />);
    expect(screen.getByText("ScamHunter")).toBeInTheDocument();
    expect(screen.getByText("Call 1930 for cyber fraud")).toBeInTheDocument();
  });
});
