// @vitest-environment jsdom

import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { BlocksPage, type BlocksPageProps } from "./blocks-page";

const props: BlocksPageProps = {
  node: "seed.bitcoin.sipa.be:8333", blockHash: "a".repeat(64),
  downloadPath: "downloads/block.dat", blockSummary: null, downloadResult: null,
};

afterEach(() => {
  cleanup();
});

describe("BlocksPage", () => {
  it.each(["", "not a hash", "a".repeat(65)])("blocks both actions for an invalid hash: %s", blockHash => {
    const onGetBlock = vi.fn();
    const onDownloadBlock = vi.fn();
    render(<BlocksPage {...props} blockHash={blockHash} onGetBlock={onGetBlock} onDownloadBlock={onDownloadBlock} />);
    fireEvent.submit(screen.getByRole("form", { name: "Lookup" }));
    fireEvent.submit(screen.getByRole("form", { name: "Download" }));
    expect(onGetBlock).not.toHaveBeenCalled();
    expect(onDownloadBlock).not.toHaveBeenCalled();
  });

  it("guards the pending lookup while leaving keyboard download submission available", () => {
    const onGetBlock = vi.fn();
    const onDownloadBlock = vi.fn();
    const { rerender } = render(<BlocksPage {...props} isLoadingBlock onGetBlock={onGetBlock} onDownloadBlock={onDownloadBlock} />);
    expect(screen.getByRole("progressbar", { name: "Block lookup in progress" })).toBeTruthy();
    expect(screen.queryByRole("progressbar", { name: "Block download in progress" })).toBeNull();
    fireEvent.submit(screen.getByRole("form", { name: "Lookup" }));
    fireEvent.submit(screen.getByRole("form", { name: "Download" }));
    expect(onGetBlock).not.toHaveBeenCalled();
    expect(onDownloadBlock).toHaveBeenCalledTimes(1);
    rerender(<BlocksPage {...props} isDownloadingBlock onGetBlock={onGetBlock} onDownloadBlock={onDownloadBlock} />);
    expect(screen.queryByRole("progressbar", { name: "Block lookup in progress" })).toBeNull();
    expect(screen.getByRole("progressbar", { name: "Block download in progress" })).toBeTruthy();
    fireEvent.submit(screen.getByRole("form", { name: "Download" }));
    expect(onDownloadBlock).toHaveBeenCalledTimes(1);
  });

  it("renders independent failures and attributes prior results to their returned hash", () => {
    const hash = "b".repeat(64);
    const { rerender } = render(<BlocksPage {...props} blockError="Peer disconnected" downloadError="Permission denied" />);
    expect(screen.getAllByRole("alert")).toHaveLength(2);
    expect(screen.queryByText("No block loaded yet.")).toBeNull();
    expect(screen.queryByText("No block downloaded yet.")).toBeNull();
    rerender(<BlocksPage {...props} blockSummary={{ hash, txCount: 2, serializedSize: 1200, coinbaseTxDetected: false }} downloadResult={{ hash, outputPath: "/tmp/returned path.dat", rawBytes: 1200 }} />);
    expect(screen.getAllByText("Result for a previous hash.")).toHaveLength(2);
    expect(screen.getAllByText(hash)).toHaveLength(2);
    expect(screen.getByText("/tmp/returned path.dat")).toBeTruthy();
    expect(screen.getByText("no", { exact: true })).toBeTruthy();
    expect(screen.getAllByRole("status")).toHaveLength(2);
  });

  it("disables unavailable actions", () => {
    render(<BlocksPage {...props} />);
    expect((screen.getByRole("button", { name: "Fetch Block" }) as HTMLButtonElement).disabled).toBe(true);
    expect((screen.getByRole("button", { name: "Download Block to Host Path" }) as HTMLButtonElement).disabled).toBe(true);
  });

  it("submits the fetch action from the block form", () => {
    const onGetBlock = vi.fn();

    render(
      <BlocksPage
        node="seed.bitcoin.sipa.be:8333"
        blockHash="000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
        downloadPath="downloads/blk-00000000-8ce26f.dat"
        blockSummary={null}
        downloadResult={null}
        onGetBlock={onGetBlock}
      />,
    );

    fireEvent.submit(screen.getByRole("button", { name: /Fetch Block/i }).closest("form")!);

    expect(onGetBlock).toHaveBeenCalledTimes(1);
  });

  it("triggers the download action independently", () => {
    const onDownloadBlock = vi.fn();

    render(
      <BlocksPage
        node="seed.bitcoin.sipa.be:8333"
        blockHash="000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
        downloadPath="downloads/blk-00000000-8ce26f.dat"
        blockSummary={null}
        downloadResult={null}
        onDownloadBlock={onDownloadBlock}
      />,
    );

    fireEvent.click(screen.getByRole("button", { name: /Download Block to Host Path/i }));

    expect(onDownloadBlock).toHaveBeenCalledTimes(1);
  });

  it("renders the editable host download path", () => {
    const onDownloadPathChange = vi.fn();

    render(
      <BlocksPage
        node="seed.bitcoin.sipa.be:8333"
        blockHash="000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
        downloadPath="downloads/blk-00000000-8ce26f.dat"
        blockSummary={null}
        downloadResult={null}
        onDownloadPathChange={onDownloadPathChange}
      />,
    );

    fireEvent.change(screen.getByRole("textbox", { name: "Host download path" }), {
      target: { value: "/tmp/custom.dat" },
    });

    expect(onDownloadPathChange).toHaveBeenCalledWith("/tmp/custom.dat");
  });
});
