/**
 * Generate an Obsidian deep link for a note.
 *
 * When `vaultName` is empty or undefined the link omits the `vault` parameter,
 * so Obsidian opens the note in whichever vault is currently active on the
 * device. This is what makes links portable across machines where the same
 * synced vault has a different local name (e.g. "vault" on macOS, another name
 * in WSL, and yet another as the CouchDB database) — a link that pins one name
 * opens nothing on the others.
 *
 * When `vaultName` is set, the link pins that vault by name (or ID).
 * Works on Mac and iOS: obsidian://open[?vault=<name>]&file=<path>
 */
export function makeDeepLink(vaultName: string | undefined, notePath: string): string {
    const cleanPath = notePath.replace(/\.md$/, "");
    const encodedPath = encodeURIComponent(cleanPath);
    const name = vaultName?.trim();
    if (!name) {
        return `obsidian://open?file=${encodedPath}`;
    }
    const encodedVault = encodeURIComponent(name);
    return `obsidian://open?vault=${encodedVault}&file=${encodedPath}`;
}
