"""Check the ADR-2046 client boundary alongside the mesh and router unit tests."""
from pathlib import Path
import unittest

CRATES = Path(__file__).resolve().parents[2] / "crates"
FORUM = CRATES / "nostr-bbs-forum-client" / "src"
BBS = CRATES / "nostr-bbs-bbs-client" / "src"


def source(path):
    return "\n".join(line for line in path.read_text().splitlines()
                     if not line.lstrip().startswith("//"))


class StratumSurfaces(unittest.TestCase):
    def test_forum_has_a_separate_gated_native_workspace(self):
        app = " ".join(source(FORUM / "app.rs").split())
        self.assertIn('path!("/stratum") view=AuthGatedWorkspace', app)
        self.assertIn('auth_gated!(AuthGatedWorkspace, Workspace)', app)
        self.assertEqual(app.count('href=base_href("/stratum")'), 2)
        self.assertEqual(app.count('mesh_visible.get().then(|| view!'), 2)
        self.assertIn("zone_access.can_access_stratum_mesh(", app)
        self.assertIn("current_app_path(&location.pathname.get())", app)
        self.assertIn("""<Show when=move || pathname().trim_end_matches('/') != "/stratum"> <crate::components::subscriptions_panel::SubscriptionsPanel />""", app)
        self.assertIn("!crate::stratum::mesh::configured_mesh_nodes().is_empty()", app)
        ui = source(FORUM / "workspace_panel/browser.rs")
        self.assertIn("zones.can_access_stratum_mesh(", ui)
        self.assertIn("Access::Granted(owner)", ui)
        self.assertIn("if nodes.is_empty()", ui)
        for path in FORUM.rglob("*.rs"):
            with self.subTest(file=path.relative_to(FORUM)):
                self.assertNotIn("StratumMeshWorkspace", source(path))
        for forbidden in ["demo_session_bytes", "getUserMedia", "SpeechRecognition"]:
            self.assertNotIn(forbidden, ui)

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

    def test_command_box_uses_the_window_switch_rules(self):
        """The view's source calls the rules tested in stratum_command_box.rs."""
        ui = " ".join(source(CRATES / "nostr-bbs-client-core/src/stratum/ui.rs").split())
        for call in ["w.pin_over(draft)", "w.reply_over(draft, &text)",
                     "w.type_into(draft, typed)", "w.command_line(draft)",
                     "|| windows.with_untracked(windows::Windows::input_frozen)",
                     "disabled=move || windows.with(windows::Windows::input_frozen)",
                     "disabled=move || !connected.get() || windows.with(windows::Windows::input_frozen)"]:
            with self.subTest(call=call):
                self.assertEqual(ui.count(call), 1)
        # Disconnect, close, error and a sent line.
        # The fifth is a window key (T0 to T5), once it has been sent.
        self.assertEqual(ui.count("cmd_input.set(String::new());"), 5)
        self.assertIn("if send_pty_bytes(&[0x02, b'0' + win]) {", ui)
        self.assertNotIn("cmd_input.set(event_target_value", ui)


if __name__ == "__main__":
    unittest.main()
