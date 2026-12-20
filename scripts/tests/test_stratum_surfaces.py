"""Check the ADR-2046 client boundary alongside the mesh and router unit tests."""
from pathlib import Path
import re
import unittest

CRATES = Path(__file__).resolve().parents[2] / "crates"
FORUM = CRATES / "nostr-bbs-forum-client" / "src"
BBS = CRATES / "nostr-bbs-bbs-client" / "src"


def source(path):
    return "\n".join(line for line in path.read_text().splitlines()
                     if not line.lstrip().startswith("//"))


class StratumSurfaces(unittest.TestCase):
    def test_forum_has_no_workspace_mount_route_or_link(self):
        exposed = re.compile(r'StratumMeshWorkspace|AuthGatedStratum|StratumPage|"/stratum(?:[/?#]|")')
        for path in FORUM.rglob("*.rs"):
            with self.subTest(file=path.relative_to(FORUM)):
                self.assertEqual(exposed.findall(source(path)), [])

    def test_forum_retains_delegation_and_private_storage(self):
        self.assertIn("delegation_cohort_delta", source(FORUM / "admin/user_table.rs"))
        self.assertIn("stratum_federation_enabled", source(FORUM / "admin/settings.rs"))
        self.assertIn("PrivateStorageCard", source(FORUM / "pages/pod_browser.rs"))
        self.assertIn("capture_invitation_from_address", source(FORUM / "main.rs"))

    def test_bbs_direct_route_and_menu_both_gate_access(self):
        app = " ".join(source(BBS / "app.rs").split())
        self.assertIn("can_access_stratum_mesh(", app)
        self.assertEqual(app.count("StratumMeshWorkspace"), 1)
        self.assertRegex(
            app,
            r"Route::Stratum => match mesh_access\.get\(\) \{ "
            r"MeshAccess::Granted\(_\) => view! ?\{[^}]*StratumMeshWorkspace",
        )
        menu = " ".join(source(BBS / "shell.rs").split())
        self.assertRegex(menu, r"<Show\s+when=move \|\| mesh_access\.get\(\)\.granted\(\)>"
                               r"(?:(?!</Show>).)*?nav\(Route::Stratum\)")
        self.assertIn("Navigate(Route::Stratum) if !mesh_access.get_untracked().granted()", menu)

    def test_workspace_starts_in_live_only_text_mode(self):
        ui = source(CRATES / "nostr-bbs-client-core/src/stratum/ui.rs")
        self.assertIn("RwSignal::new(StratumTab::Text)", ui)
        self.assertNotIn("demo_session_bytes", ui)
        self.assertNotIn("theme_override", ui)
        self.assertNotIn("server_fallback_endpoint", ui)


if __name__ == "__main__":
    unittest.main()
