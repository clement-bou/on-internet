// on-internet UI translations — part C (dashboard, users detail, admin, landing)
// Fusion (et non remplacement) : ce fichier enrichit les locales définies
// dans i18n-a/b. Object.assign(I18N, { en: {...} }) écraserait tout le bloc
// existant — d'où les libellés bruts sur les boutons.
function i18nMerge(entries) {
  for (const [code, dict] of Object.entries(entries)) {
    I18N[code] = Object.assign({}, I18N[code], dict);
  }
}
i18nMerge({
  en: {
    metrics_sites: 'Sites', metrics_live: 'Live', host_capacity: 'Host capacity',
    mcp_title: 'MCP endpoint', mcp_hint: 'Use it with one of the tokens below to plug an agent in (Vibe CLI, custom connector, etc.).',
    requests_title: 'Invitation requests', requests_hint: 'Users can ask an admin to invite an account. Approving sends the magic link by email in the requester\'s name.',
    requested_by: 'by', approve: 'Approve', reject: 'Reject',
    prompt_username_for: 'Username for the invited account:', approved_toast: 'Invitation approved and emailed',
    rejected_toast: 'Request rejected', invited_by: 'invited by',
    share_no_account: 'This email has no account yet — only an admin can invite one.',
    request_invite_btn: 'Request an invitation', request_sent: 'Invitation request sent to the administrators.',
    shared_title: 'Shared with me',
    reveal_tokens: 'Reveal API/MCP tokens', tab_home: 'Home', preview_btn: 'Preview',
    sec_sites_apps: 'Sites & apps', sec_access: 'Access', sec_resources: 'Resources',
    sec_secrets: 'Secrets & connections', sec_sessions_tokens: 'Sessions & tokens', sec_archive: 'Archive',
    grants_given: 'Granted on my sites', shares_received: 'Shared with me', public_badge: 'public', private_badge: 'private',
    open_in_panel: 'Manage', manage_link: 'Manage ↗', sessions_active: 'Active sessions', last_used: 'last used', expires: 'expires',
    created_label: 'Created', shared_with: 'Shared with', not_shared: 'Not shared', invite_email_ph: 'email to invite', invite_btn: 'Invite',
    open_site: 'Open site', make_public: 'Make public', make_private: 'Make private', deactivate: 'Deactivate & archive',
    confirm_deactivate: 'Confirm? (the site is archived, not deleted)', revoke: 'Revoke', updated_ok: 'Updated', err_generic: 'Action failed',
    sec_my_sites: 'My sites', sec_my_apps: 'My apps', sec_shared_with_me: 'Shared with me', sec_usage: 'Usage', sec_sessions: 'Sessions',
    sec_my_account: 'My account', acc_username: 'Username', acc_email: 'Email', acc_password: 'Password',
    acc_current_pw_ph: 'current password', acc_new_pw_ph: 'new password (8+)', acc_change_pw: 'Change', save_btn: 'Save',
    shared_by: 'by', acc_updated: 'Account updated', admin_panel_link: 'Admin panel', sess_ui_group: 'Browser connections (UI)', sess_llm_group: 'Agent / LLM connections (MCP)', rotate_btn: 'Rotate', token_rotated: 'New token (shown once):', no_tokens: 'No agent token.', token_new_name_ph: 'token name (e.g. mistral)', token_create_btn: 'Create token', token_created: 'Token created (shown once):', copy_mcp: 'Copy MCP link', exposure_title: 'Exposure', view_mcp_tools: 'View MCP functions', view_logs: 'Logs', logs_title: 'Container logs', mcp_tools_title: 'MCP functions', mcp_tools_empty: 'No tool declared - the app does not implement a valid MCP server yet.', exposure_hint: 'MCP for agents, API for shares', acc_renamed_redirect: 'Username changed — redirecting to your new page…',
    err_channels_empty: 'Keep at least one channel — revoke the access instead',
    working: 'Working…', sessions_device: 'device', sessions_unknown_ua: 'unknown device',
    sessions_opened: 'opened', sessions_last_seen: 'last active', sessions_close: 'Close',
    profile_label: 'Profile', role_label: 'Role', sites_static: 'Static sites', usage_sites: 'Sites', usage_apps: 'Apps',
    secrets_empty: 'No secrets yet — the vault lands with #28 (metadata only here, values never rendered).',
    storage: 'Storage', buckets: 'Buckets', tokens: 'Tokens', apps: 'Apps',
    edit_channels: 'Edit channels', channels_updated: 'Channels updated', qr_code: 'QR code', copy_url: 'Copy URL', copied: 'Copied',
    tokens_note: 'Tokens are shown once — previous values stop working immediately. Use them as Authorization: Bearer.',
    storage_title: 'Storage (S3)', storage_hint: 'Object-storage buckets for your apps. Each bucket is capped in size; your total quota follows your bucket limit.',
    storage: 'storage', disk_usage: 'on disk', buckets_count: 'buckets',
    filter_all_kinds: 'All kinds', kind_static: 'Static', kind_app: 'With state (app)',
    back_to_sites: 'Back to sites', back_to_users: 'Back to users', shares_title: 'Sharing — {0}',
    share_hint: 'Send a one-shot link by email (valid 24 h). Opening it grants access; without an account, the link creates one in a single step.',
    share_email: 'Email address', share_send: 'Send invitation', share_sent: 'Invitation sent to {0}',
    pending_shares: 'Pending invitations (link not opened yet)', pending_badge: 'pending',
    no_shares: 'Not shared with anyone yet.', revoked_share: 'Access revoked for {0}',
    defaults_hint: 'Applied to the sites you create from now on. Your agent can always override them at deploy time.',
    def_vis: 'Public by default (unchecked = private)', saved: 'Saved',
    share_landing_title: '“{0}” has been shared with you',
    share_landing_intro: 'You are one click away from the page. Opening it will sign you in automatically.',
    share_landing_new: 'Create your account to open the page — your email is already verified by this link.',
    share_username: 'Username', open_page: 'Open page',
    err_share_link_title: 'This link is no longer valid',
    err_share_link: 'It has already been used or has expired. Ask the owner to share the page again.',
    username_label: 'Username (your URL namespace: <username>.on-internet.cloud/page/)',
    username_hint: 'Lowercase, digits, hyphens. Must be unused. Renaming moves all your pages to the new URL.',
    restore: 'Restore', static: 'static',
    cpu: 'CPU', ram: 'RAM', disk: 'Disk', load: 'Load', cores: 'vCPU',
    filter_all: 'All users', created: 'Live since', last_visit: 'Last visit',
    visits_today: 'visits today', never: 'never',
    admin_tab: 'Admin', host_setup: 'Hosts', environment: 'Environment', capacity: 'Capacity',
    git_sync: 'Git sync', git_soon: 'Coming soon: automatic backup of published pages to a Git repository.',
    git_help: 'Backup of published pages to a Git repository: full snapshot + desired-state manifest (sites.yaml), pushed after each change. Never blocks a deployment.',
    git_remote: 'Git remote (SSH URL)', git_branch: 'Branch', git_key: 'SSH key path (optional)',
    git_enabled: 'Enable Git mirror', git_save: 'Save', git_sync_now: 'Sync now', git_test: 'Test connection', git_last_sync: 'Last sync',
    sessions_title: 'Active sessions', current_session: 'this device', logout_everywhere: 'Log out everywhere',
    totp_title: 'Two-factor authentication (TOTP)', totp_enable: 'Enable 2FA', totp_disable: 'Disable 2FA',
    totp_enabled_txt: '2FA is enabled on your account.', totp_disabled_txt: 'Protect your account with a one-time code from your authenticator app.',
    totp_required_banner: 'An administrator requires 2FA on your account. Please enable it.',
    totp_setup_hint: 'Scan the URI in your authenticator app (or enter the secret), then confirm with the current code.',
    totp_secret: 'Secret (base32)', totp_uri: 'otpauth URI', totp_confirm: 'Current code', totp_confirm_btn: 'Confirm and enable',
    totp_recovery_warn: 'Recovery codes — shown only once. Store them somewhere safe; each works a single time.',
    totp_code_label: '2FA code', err_totp_required: 'Enter your 2FA code', copy_all: 'Copy all',
    totp_disable_confirm: 'Enter your password to disable 2FA.',
    totp_require: 'Require 2FA', totp_unrequire: 'Unrequire 2FA', totp_req_badge: '2FA required',
    step_account: '1 \u00b7 Account', step_agent: '2 \u00b7 Agent', welcome_toast: 'Welcome aboard! Now plug in your agent.',
    no_users: 'No user yet \u2014 invite someone from the invite form above.', deployed_toast: 'Deployed: {0}',
    now_private: '{0} is now private', now_public: '{0} is now public', saved_toast: 'Saved',
    git_synced_toast: 'Git mirror synced',
    archive_title: 'Archived sites', archived_on: 'archived', restore_btn: 'Restore',
    smtp_title: 'Email delivery (SMTP)', smtp_help: 'Magic links (invitations, resets) are emailed when enabled; otherwise they are shown to the admin.',
    smtp_host: 'SMTP host', smtp_port: 'Port (587 STARTTLS / 465 TLS)', smtp_user: 'Username (mailbox)',
    smtp_pass: 'Password', smtp_from: 'Sender (From)', smtp_enabled: 'Enable email delivery',
    smtp_test: 'Send test email', smtp_test_prompt: 'Send a test email to:', smtp_test_sent: 'Test email sent to {0}',
    signup_email: 'Your email', signup_btn: 'Send me a magic link', request_access: 'No account? Request access',
    err_email: 'Enter a valid email address', signup_sent: 'Sent! Check your inbox (24h validity).',
    open_signup_label: 'Allow self-signup (request by email)',
    confirm_purge_archive: 'Permanently delete archived site {0}? This cannot be undone.',
    purge_archive: 'Delete permanently',
    purged_toast: 'Archived site purged',
    env_name: 'Host (IP or domain)', env_user: 'SSH user', env_webroot: 'Web root (sites directory)',
    env_key: 'SSH key path (optional)', env_path_base: 'Path-based URLs (https://domain — priority)',
    env_subdomain_base: 'Subdomain URLs (domain, optional)', env_kubeconfig: 'Kubeconfig path (optional)',
    env_context: 'Kube context (optional)', env_max_sites: 'Max sites on this host (empty = unlimited)',
    env_min_disk: 'Min free disk MB (refuse deploys below)',
    no_sessions: 'No other active session', confirm_logout_everywhere: 'Log out from ALL devices (including this one)?',
    tokens_count: 'tokens', sites_count: 'sites', no_password: 'no password',
    select_user: 'Select a user to see their sites',
    hero_title: 'Your site, online in seconds',
    redeploy_btn: 'Redeploy', confirm_redeploy: 'Rebuild and restart the container of {0}? (data in S3 is kept)', redeployed_ok: 'Redeployed',
    hero_sub: 'on-internet deploys any HTML page and gives it a live URL — with editing, versioning and MCP for your agents.',
    hero_f1: 'Deploy any HTML page, get a live URL',
    hero_f2: 'Edit or rename without redeploying',
    hero_f3: 'Your AI agents deploy via MCP',
    landing_cta: 'Create my account'
  },
  fr: {
    metrics_sites: 'Sites', metrics_live: 'Live', host_capacity: 'Capacité de l\'hôte',
    mcp_title: 'Lien MCP', mcp_hint: 'À utiliser avec un token ci-dessous pour brancher un agent (Vibe CLI, custom connector, etc.).',
    requests_title: 'Demandes d\'invitation', requests_hint: 'Les users peuvent demander à un admin d\'inviter un compte. L\'approbation envoie le magic link par email au nom du demandeur.',
    requested_by: 'par', approve: 'Approuver', reject: 'Rejeter',
    prompt_username_for: 'Nom d\'utilisateur pour le compte invité :', approved_toast: 'Invitation approuvée et envoyée',
    rejected_toast: 'Demande rejetée', invited_by: 'invité par',
    share_no_account: 'Cet email n\'a pas encore de compte — seul un admin peut en inviter un.',
    request_invite_btn: 'Demander une invitation', request_sent: 'Demande envoyée aux administrateurs.',
    shared_title: 'Partagé avec moi',
    reveal_tokens: 'Révéler les tokens API/MCP', tab_home: 'Accueil', preview_btn: 'Aperçu',
    sec_sites_apps: 'Sites & apps', sec_access: 'Accès', sec_resources: 'Ressources',
    sec_secrets: 'Secrets & connexions', sec_sessions_tokens: 'Sessions & tokens', sec_archive: 'Archives',
    grants_given: 'Accordés sur mes sites', shares_received: 'Partagés avec moi', public_badge: 'public', private_badge: 'privé',
    open_in_panel: 'Gérer', manage_link: 'Gérer ↗', sessions_active: 'Sessions actives', last_used: 'dernière utilisation', expires: 'expire',
    created_label: 'Créé', shared_with: 'Partagé avec', not_shared: 'Non partagé', invite_email_ph: 'email à inviter', invite_btn: 'Inviter',
    open_site: 'Ouvrir le site', make_public: 'Rendre public', make_private: 'Rendre privé', deactivate: 'Désactiver et archiver',
    confirm_deactivate: 'Confirmer ? (le site est archivé, pas supprimé)', revoke: 'Révoquer', updated_ok: 'Mis à jour', err_generic: 'Action échouée',
    sec_my_sites: 'Mes sites', sec_my_apps: 'Mes apps', sec_shared_with_me: 'Partagés avec moi', sec_usage: 'Usage', sec_sessions: 'Sessions',
    sec_my_account: 'Mon compte', acc_username: "Nom d'utilisateur", acc_email: 'Email', acc_password: 'Mot de passe',
    acc_current_pw_ph: 'mot de passe actuel', acc_new_pw_ph: 'nouveau mot de passe (8+)', acc_change_pw: 'Changer', save_btn: 'Enregistrer',
    shared_by: 'par', acc_updated: 'Compte mis à jour', admin_panel_link: 'Panel admin', sess_ui_group: 'Connexions navigateur (UI)', sess_llm_group: 'Connexions agents / LLM (MCP)', rotate_btn: 'R\u00e9g\u00e9n\u00e9rer', token_rotated: 'Nouveau token (affich\u00e9 une fois) :', no_tokens: 'Aucun token d\u2019agent.', token_new_name_ph: 'nom du token (ex. mistral)', token_create_btn: 'Cr\u00e9er un token', token_created: 'Token cr\u00e9\u00e9 (affich\u00e9 une fois)\u00a0:', copy_mcp: 'Copier le lien MCP', exposure_title: 'Exposition', view_mcp_tools: 'Voir les fonctions MCP', view_logs: 'Logs', logs_title: 'Logs du conteneur', mcp_tools_title: 'Fonctions MCP', mcp_tools_empty: 'Aucune fonction d\u00e9clar\u00e9e - l\u2019app n\u2019impl\u00e9mente pas encore un server MCP valide.', exposure_hint: 'MCP pour les agents, API pour les partages', acc_renamed_redirect: "Nom d'utilisateur modifié — redirection…",
    err_channels_empty: 'Garde au moins un canal — r\u00e9voque plut\u00f4t l\u2019acc\u00e8s',
    working: 'En cours…', sessions_device: 'appareil', sessions_unknown_ua: 'appareil inconnu',
    sessions_opened: 'ouverte', sessions_last_seen: 'derni\u00e8re activit\u00e9', sessions_close: 'Fermer',
    profile_label: 'Profil', role_label: 'R\u00f4le', sites_static: 'Sites statiques', usage_sites: 'Sites', usage_apps: 'Apps',
    secrets_empty: 'Pas encore de secrets — le vault arrive avec #28 (métadonnées ici, jamais les valeurs).',
    storage: 'Stockage', buckets: 'Buckets', tokens: 'Tokens', apps: 'Apps',
    edit_channels: 'Modifier les canaux', channels_updated: 'Canaux mis à jour', qr_code: 'QR code', copy_url: 'Copier l\'URL', copied: 'Copié',
    tokens_note: 'Tokens affichés une seule fois — les anciennes valeurs sont révoquées immédiatement. À utiliser en Authorization: Bearer.',
    storage_title: 'Stockage (S3)', storage_hint: 'Buckets object storage pour vos apps. Chaque bucket est limité en taille ; votre quota total suit votre limite de buckets.',
    storage: 'stockage', disk_usage: 'sur disque', buckets_count: 'buckets',
    filter_all_kinds: 'Tous types', kind_static: 'Statique', kind_app: 'Avec état (app)',
    cpu: 'CPU', ram: 'RAM', disk: 'Disque', load: 'Charge', cores: 'vCPU',
    filter_all: 'Tous les users', created: 'Live depuis', last_visit: 'Dernière visite',
    visits_today: 'visites aujourd\'hui', never: 'jamais',
    admin_tab: 'Admin', host_setup: 'Hôtes', environment: 'Environnement', capacity: 'Capacité',
    git_sync: 'Sync Git', git_soon: 'À venir : sauvegarde automatique des pages publiées dans un dépôt Git.',
    git_help: 'Sauvegarde des pages publiées dans un dépôt Git : snapshot complet + manifest d\'état désiré (sites.yaml), poussé à chaque changement. Ne bloque jamais un déploiement.',
    git_remote: 'Remote Git (URL SSH)', git_branch: 'Branche', git_key: 'Chemin de la clé SSH (optionnel)',
    git_enabled: 'Activer le miroir Git', git_save: 'Enregistrer', git_sync_now: 'Synchroniser', git_test: 'Tester la connexion', git_last_sync: 'Dernière sync',
    sessions_title: 'Sessions actives', current_session: 'cet appareil', logout_everywhere: 'Me déconnecter partout',
    totp_title: 'Authentification à deux facteurs (TOTP)', totp_enable: 'Activer la 2FA', totp_disable: 'Désactiver la 2FA',
    totp_enabled_txt: 'La 2FA est activée sur votre compte.', totp_disabled_txt: 'Protégez votre compte avec un code à usage unique depuis votre app authenticator.',
    totp_required_banner: 'Un administrateur exige la 2FA sur votre compte. Merci de l\'activer.',
    totp_setup_hint: 'Scannez l\'URI dans votre app authenticator (ou saisissez le secret), puis confirmez avec le code actuel.',
    totp_secret: 'Secret (base32)', totp_uri: 'URI otpauth', totp_confirm: 'Code actuel', totp_confirm_btn: 'Confirmer et activer',
    totp_recovery_warn: 'Codes de récupération — affichés une seule fois. Gardez-les en lieu sûr ; chacun fonctionne une seule fois.',
    totp_code_label: 'Code 2FA', err_totp_required: 'Saisissez votre code 2FA', copy_all: 'Tout copier',
    totp_disable_confirm: 'Saisissez votre mot de passe pour désactiver la 2FA.',
    totp_require: 'Exiger la 2FA', totp_unrequire: 'Ne plus exiger la 2FA', totp_req_badge: '2FA exigée',
    step_account: '1 \u00b7 Compte', step_agent: '2 \u00b7 Agent', welcome_toast: 'Bienvenue \u00e0 bord ! Branchez maintenant votre agent.',
    no_users: 'Aucun utilisateur \u2014 invitez quelqu\'un via le formulaire ci-dessus.', deployed_toast: 'D\u00e9ploy\u00e9 : {0}',
    now_private: '{0} est d\u00e9sormais priv\u00e9', now_public: '{0} est d\u00e9sormais public', saved_toast: 'Enregistr\u00e9',
    git_synced_toast: 'Miroir Git synchronis\u00e9',
    archive_title: 'Sites archiv\u00e9s', archived_on: 'archiv\u00e9', restore_btn: 'Restaurer',
    smtp_title: 'Livraison email (SMTP)', smtp_help: 'Les liens magiques (invitations, resets) sont envoy\u00e9s par email une fois activ\u00e9 ; sinon ils restent affich\u00e9s \u00e0 l\'admin.',
    smtp_host: 'H\u00f4te SMTP', smtp_port: 'Port (587 STARTTLS / 465 TLS)', smtp_user: 'Identifiant (bo\u00eete)',
    smtp_pass: 'Mot de passe', smtp_from: 'Exp\u00e9diteur (From)', smtp_enabled: 'Activer la livraison email',
    smtp_test: 'Envoyer un email de test', smtp_test_prompt: 'Envoyer un email de test \u00e0 :', smtp_test_sent: 'Email de test envoy\u00e9 \u00e0 {0}',
    signup_email: 'Votre email', signup_btn: 'Recevoir un lien magique', request_access: 'Pas de compte ? Demander l\'acc\u00e8s',
    err_email: 'Saisissez une adresse email valide', signup_sent: 'Envoy\u00e9 ! V\u00e9rifiez votre bo\u00eete (valable 24 h).',
    open_signup_label: 'Autoriser l\'inscription libre (demande par email)',
    confirm_purge_archive: 'Supprimer d\u00e9finitivement le site archiv\u00e9 {0} ? Irr\u00e9versible.',
    purge_archive: 'Supprimer d\u00e9finitivement',
    purged_toast: 'Site archiv\u00e9 supprim\u00e9',
    env_name: 'H\u00f4te (IP ou domaine)', env_user: 'Utilisateur SSH', env_webroot: 'Racine web (r\u00e9pertoire des sites)',
    env_key: 'Chemin de cl\u00e9 SSH (optionnel)', env_path_base: 'URLs en routes (https://domaine — prioritaire)',
    env_subdomain_base: 'URLs en sous-domaines (domaine, optionnel)', env_kubeconfig: 'Chemin kubeconfig (optionnel)',
    env_context: 'Contexte kube (optionnel)', env_max_sites: 'Sites max sur cet h\u00f4te (vide = illimit\u00e9)',
    env_min_disk: 'Disque libre min en Mo (refuse en dessous)',
    no_sessions: 'Aucune autre session active', confirm_logout_everywhere: 'Déconnecter TOUS les appareils (celui-ci inclus) ?',
    tokens_count: 'tokens', sites_count: 'sites', no_password: 'sans mot de passe',
    select_user: 'Sélectionne un utilisateur pour voir ses sites',
    hero_title: 'Ton site, en ligne en quelques secondes',
    redeploy_btn: 'Redéployer', confirm_redeploy: 'Rebuild et redémarrer le conteneur de {0} ? (les données S3 sont conservées)', redeployed_ok: 'Redéployé',
    hero_sub: 'on-internet déploie toute page HTML et lui donne une URL live — avec édition, versioning et MCP pour tes agents.',
    hero_f1: 'Déploie toute page HTML, reçois une URL live',
    hero_f2: 'Édite ou renomme sans redéployer',
    hero_f3: 'Tes agents IA déploient via MCP',
    landing_cta: 'Créer mon compte',
    share: 'Partager',
    back_to_sites: 'Retour aux sites', back_to_users: 'Retour aux utilisateurs',
    shares_title: 'Partage — {0}',
    share_hint: 'Envoie un lien à usage unique par email (valide 24 h). La personne obtient l\'accès en l\'ouvrant ; sans compte, le lien lui en crée un en une étape.',
    share_email: 'Adresse email',
    share_send: 'Envoyer l\'invitation',
    share_sent: 'Invitation envoyée à {0}',
    pending_shares: 'Invitations en attente (lien pas encore ouvert)',
    pending_badge: 'en attente',
    shared_with: 'Personnes ayant accès',
    no_shares: 'Pas encore partagé avec personne.',
    revoke: 'Révoquer',
    revoked_share: 'Accès révoqué pour {0}',
    defaults_title: 'Défauts des nouveaux sites',
    defaults_hint: 'Appliqués aux sites que tu crées à partir de maintenant. Ton agent peut toujours les outrepasser par déploiement.',
    def_vis: 'Publics par défaut (décoché = privé)',
    def_style: 'Style d\'URL',
    def_style_path: 'Chemin — on-internet.cloud/site/',
    def_style_sub: 'Sous-domaine — site.on-internet.cloud',
    saved: 'Enregistré',
    share_landing_title: '« {0} » a été partagée avec toi',
    share_landing_intro: 'Tu es à un clic de la page. L\'ouvrir te connectera automatiquement.',
    share_landing_new: 'Crée ton compte pour ouvrir la page — ton email est déjà vérifié par ce lien.',
    share_username: 'Nom d\'utilisateur',
    open_page: 'Ouvrir la page',
    err_share_link_title: 'Ce lien n\'est plus valide',
    err_share_link: 'Il a déjà été utilisé ou a expiré. Demande au propriétaire de repartager la page.',
    username_label: 'Nom d\'utilisateur (ton namespace d\'URL : <username>.on-internet.cloud/page/)',
    username_hint: 'Minuscules, chiffres, tirets. Doit être inutilisé. Le renommage déplace toutes tes pages vers la nouvelle URL.'
  },
  de: {
    metrics_sites: 'Sites', metrics_live: 'Live', host_capacity: 'Host-Kapazität',
    cpu: 'CPU', ram: 'RAM', disk: 'Festplatte', load: 'Last', cores: 'vCPU',
    filter_all: 'Alle Benutzer', created: 'Live seit', last_visit: 'Letzter Besuch',
    visits_today: 'Besuche heute', never: 'nie',
    admin_tab: 'Admin', host_setup: 'Hosts', environment: 'Umgebung', capacity: 'Kapazität',
    git_sync: 'Git-Sync', git_soon: 'Demnächst: automatisches Backup veröffentlichter Seiten in ein Git-Repository.',
    tokens_count: 'Tokens', sites_count: 'Sites', no_password: 'kein Passwort',
    select_user: 'Wähle einen Benutzer, um dessen Sites zu sehen',
    hero_title: 'Deine Site in Sekunden online',
    redeploy_btn: 'Neu bereitstellen', confirm_redeploy: 'Container von {0} neu bauen und starten? (S3-Daten bleiben erhalten)', redeployed_ok: 'Neu bereitgestellt',
    hero_sub: 'on-internet stellt jede HTML-Seite bereit und gibt ihr eine Live-URL — mit Bearbeitung, Versionierung und MCP für deine Agenten.',
    hero_f1: 'Beliebige HTML-Seite bereitstellen, Live-URL erhalten',
    hero_f2: 'Bearbeiten oder umbenennen ohne Neubereitstellung',
    hero_f3: 'Deine KI-Agenten stellen über MCP bereit',
    landing_cta: 'Konto erstellen'
  },
  es: {
    metrics_sites: 'Sites', metrics_live: 'Live', host_capacity: 'Capacidad del host',
    cpu: 'CPU', ram: 'RAM', disk: 'Disco', load: 'Carga', cores: 'vCPU',
    filter_all: 'Todos', created: 'Live desde', last_visit: 'Última visita',
    visits_today: 'visitas hoy', never: 'nunca',
    admin_tab: 'Admin', host_setup: 'Hosts', environment: 'Entorno', capacity: 'Capacidad',
    git_sync: 'Sync Git', git_soon: 'Próximamente: copia de seguridad automática de las páginas publicadas en un repositorio Git.',
    tokens_count: 'tokens', sites_count: 'sites', no_password: 'sin contraseña',
    select_user: 'Selecciona un usuario para ver sus sites',
    hero_title: 'Tu sitio, online en segundos',
    redeploy_btn: 'Redesplegar', confirm_redeploy: '¿Reconstruir y reiniciar el contenedor de {0}? (los datos S3 se conservan)', redeployed_ok: 'Redesplegado',
    hero_sub: 'on-internet despliega cualquier página HTML y le da una URL en vivo — con edición, versionado y MCP para tus agentes.',
    hero_f1: 'Despliega cualquier página HTML, obtén una URL en vivo',
    hero_f2: 'Edita o renombra sin redesplegar',
    hero_f3: 'Tus agentes de IA despliegan vía MCP',
    landing_cta: 'Crear mi cuenta'
  },
  it: {
    metrics_sites: 'Siti', metrics_live: 'Live', host_capacity: 'Capacità dell\'host',
    cpu: 'CPU', ram: 'RAM', disk: 'Disco', load: 'Carico', cores: 'vCPU',
    filter_all: 'Tutti', created: 'Online dal', last_visit: 'Ultima visita',
    visits_today: 'visite oggi', never: 'mai',
    admin_tab: 'Admin', host_setup: 'Host', environment: 'Ambiente', capacity: 'Capacità',
    git_sync: 'Sync Git', git_soon: 'In arrivo: backup automatico delle pagine pubblicate in un repository Git.',
    tokens_count: 'token', sites_count: 'siti', no_password: 'senza password',
    select_user: 'Seleziona un utente per vedere i suoi siti',
    hero_title: 'Il tuo sito, online in pochi secondi',
    redeploy_btn: 'Ridistribuisci', confirm_redeploy: 'Ricostruire e riavviare il container di {0}? (i dati S3 restano)', redeployed_ok: 'Ridistribuito',
    hero_sub: 'on-internet distribuisce qualsiasi pagina HTML e le assegna un URL live — con modifica, versionamento e MCP per i tuoi agenti.',
    hero_f1: 'Distribuisci qualsiasi pagina HTML, ottieni un URL live',
    hero_f2: 'Modifica o rinomina senza ridistribuire',
    hero_f3: 'I tuoi agenti IA distribuiscono via MCP',
    landing_cta: 'Crea il mio account'
  },
  pt: {
    metrics_sites: 'Sites', metrics_live: 'Live', host_capacity: 'Capacidade do host',
    cpu: 'CPU', ram: 'RAM', disk: 'Disco', load: 'Carga', cores: 'vCPU',
    filter_all: 'Todos', created: 'Live desde', last_visit: 'Última visita',
    visits_today: 'visitas hoje', never: 'nunca',
    admin_tab: 'Admin', host_setup: 'Hosts', environment: 'Ambiente', capacity: 'Capacidade',
    git_sync: 'Sync Git', git_soon: 'Brevemente: backup automático das páginas publicadas num repositório Git.',
    tokens_count: 'tokens', sites_count: 'sites', no_password: 'sem palavra-passe',
    select_user: 'Seleciona um utilizador para ver os seus sites',
    hero_title: 'O teu site, online em segundos',
    redeploy_btn: 'Reimplementar', confirm_redeploy: 'Reconstruir e reiniciar o contentor de {0}? (os dados S3 são mantidos)', redeployed_ok: 'Reimplementado',
    hero_sub: 'o on-internet publica qualquer página HTML e dá-lhe um URL live — com edição, versionamento e MCP para os teus agentes.',
    hero_f1: 'Publica qualquer página HTML, recebe um URL live',
    hero_f2: 'Edita ou renomeia sem republisar',
    hero_f3: 'Os teus agentes de IA publicam via MCP',
    landing_cta: 'Criar a minha conta'
  },
  nl: {
    metrics_sites: 'Sites', metrics_live: 'Live', host_capacity: 'Hostcapaciteit',
    cpu: 'CPU', ram: 'RAM', disk: 'Schijf', load: 'Belasting', cores: 'vCPU',
    filter_all: 'Alle gebruikers', created: 'Live sinds', last_visit: 'Laatste bezoek',
    visits_today: 'bezoeken vandaag', never: 'nooit',
    admin_tab: 'Admin', host_setup: 'Hosts', environment: 'Omgeving', capacity: 'Capaciteit',
    git_sync: 'Git-sync', git_soon: 'Binnenkort: automatische backup van gepubliceerde pagina\'s naar een Git-repository.',
    tokens_count: 'tokens', sites_count: 'sites', no_password: 'geen wachtwoord',
    select_user: 'Kies een gebruiker om zijn sites te zien',
    hero_title: 'Je site in seconden online',
    redeploy_btn: 'Opnieuw deployen', confirm_redeploy: 'Container van {0} herbouwen en herstarten? (S3-gegevens blijven behouden)', redeployed_ok: 'Opnieuw gedeployed',
    hero_sub: 'on-internet publiceert elke HTML-pagina en geeft er een live-URL — met bewerken, versiebeheer en MCP voor je agents.',
    hero_f1: 'Publiceer elke HTML-pagina, krijg een live-URL',
    hero_f2: 'Bewerk of hernoem zonder opnieuw uit te rollen',
    hero_f3: 'Je AI-agents publiceren via MCP',
    landing_cta: 'Maak mijn account'
  },
  pl: {
    metrics_sites: 'Witryny', metrics_live: 'Live', host_capacity: 'Pojemność hosta',
    cpu: 'CPU', ram: 'RAM', disk: 'Dysk', load: 'Obciążenie', cores: 'vCPU',
    filter_all: 'Wszyscy', created: 'Live od', last_visit: 'Ostatnia wizyta',
    visits_today: 'wizyt dziś', never: 'nigdy',
    admin_tab: 'Admin', host_setup: 'Hosty', environment: 'Środowisko', capacity: 'Pojemność',
    git_sync: 'Sync Git', git_soon: 'Wkrótce: automatyczna kopia zapasowa opublikowanych witryn do repozytorium Git.',
    tokens_count: 'tokeny', sites_count: 'witryny', no_password: 'bez hasła',
    select_user: 'Wybierz użytkownika, aby zobaczyć jego witryny',
    hero_title: 'Twoja witryna online w kilka sekund',
    redeploy_btn: 'Wdróż ponownie', confirm_redeploy: 'Przebudować i zrestartować kontener {0}? (dane S3 są zachowane)', redeployed_ok: 'Wdrożono ponownie',
    hero_sub: 'on-internet wdraża dowolną stronę HTML i daje jej aktywny URL — z edycją, wersjonowaniem i MCP dla Twoich agentów.',
    hero_f1: 'Wdrażaj dowolną stronę HTML, otrzymaj aktywny URL',
    hero_f2: 'Edytuj lub zmieniaj nazwę bez ponownego wdrożenia',
    hero_f3: 'Twoi agenci AI wdrażają przez MCP',
    landing_cta: 'Utwórz moje konto'
  },
  sv: {
    metrics_sites: 'Webbplatser', metrics_live: 'Live', host_capacity: 'Värdkapacitet',
    cpu: 'CPU', ram: 'RAM', disk: 'Disk', load: 'Last', cores: 'vCPU',
    filter_all: 'Alla', created: 'Live sedan', last_visit: 'Senaste besök',
    visits_today: 'besök idag', never: 'aldrig',
    admin_tab: 'Admin', host_setup: 'Värdar', environment: 'Miljö', capacity: 'Kapacitet',
    git_sync: 'Git-synk', git_soon: 'Snart: automatisk säkerhetskopiering av publicerade sidor till ett Git-arkiv.',
    tokens_count: 'tokens', sites_count: 'webbplatser', no_password: 'inget lösenord',
    select_user: 'Välj en användare för att se deras webbplatser',
    hero_title: 'Din webbplats online på sekunder',
    redeploy_btn: 'Distribuera om', confirm_redeploy: 'Bygg om och starta om behållaren för {0}? (S3-data finns kvar)', redeployed_ok: 'Distribuerad om',
    hero_sub: 'on-internet distribuerar valfri HTML-sida och ger den en live-URL — med redigering, versionshantering och MCP för dina agenter.',
    hero_f1: 'Distribuera valfri HTML-sida, få en live-URL',
    hero_f2: 'Redigera eller byt namn utan omstart',
    hero_f3: 'Dina AI-agenter distribuerar via MCP',
    landing_cta: 'Skapa mitt konto'
  },
  da: {
    metrics_sites: 'Sites', metrics_live: 'Live', host_capacity: 'Værtkapacitet',
    cpu: 'CPU', ram: 'RAM', disk: 'Disk', load: 'Belastning', cores: 'vCPU',
    filter_all: 'Alle', created: 'Live siden', last_visit: 'Sidste besøg',
    visits_today: 'besøg i dag', never: 'aldrig',
    admin_tab: 'Admin', host_setup: 'Værter', environment: 'Miljø', capacity: 'Kapacitet',
    git_sync: 'Git-sync', git_soon: 'Snart: automatisk backup af offentliggjorte sider til et Git-repository.',
    tokens_count: 'tokens', sites_count: 'sites', no_password: 'ingen adgangskode',
    select_user: 'Vælg en bruger for at se deres sites',
    hero_title: 'Din site online på sekunder',
    redeploy_btn: 'Geninstaller', confirm_redeploy: 'Genbyg og genstart beholderen for {0}? (S3-data bevares)', redeployed_ok: 'Geninstalleret',
    hero_sub: 'on-internet udruller enhver HTML-side og giver den en live-URL — med redigering, versionering og MCP til dine agenter.',
    hero_f1: 'Udrul enhver HTML-side, få en live-URL',
    hero_f2: 'Redigér eller omdøb uden at udrulle igen',
    hero_f3: 'Dine AI-agenter udruller via MCP',
    landing_cta: 'Opret min konto'
  },
  fi: {
    metrics_sites: 'Sivustot', metrics_live: 'Live', host_capacity: 'Isännän kapasiteetti',
    cpu: 'CPU', ram: 'RAM', disk: 'Levy', load: 'Kuormitus', cores: 'vCPU',
    filter_all: 'Kaikki', created: 'Live alkaen', last_visit: 'Viimeisin käynti',
    visits_today: 'käyntiä tänään', never: 'ei koskaan',
    admin_tab: 'Ylläpito', host_setup: 'Isäntäkkeet', environment: 'Ympäristö', capacity: 'Kapasiteetti',
    git_sync: 'Git-synkronointi', git_soon: 'Tulossa: julkaistujen sivujen automaattinen varmuuskopiointi Git-repositorioon.',
    tokens_count: 'tokenia', sites_count: 'sivustoa', no_password: 'ei salasanaa',
    select_user: 'Valitse käyttäjä nähdäksesi hänen sivustonsa',
    hero_title: 'Sivustosi verkkoon sekunneissa',
    redeploy_btn: 'Ota uudelleen käyttöön', confirm_redeploy: 'Rakenna ja käynnistä kontti {0} uudelleen? (S3-data säilyy)', redeployed_ok: 'Otettu uudelleen käyttöön',
    hero_sub: 'on-internet julkaisee minkä tahansa HTML-sivun ja antaa sille live-URL:n — muokkauksella, versioinnilla ja MCP:llä agenteillesi.',
    hero_f1: 'Julkaise mikä tahansa HTML-sivu, saat live-URL:n',
    hero_f2: 'Muokkaa tai nimeä uudelleen ilman uudelleenjulkaisua',
    hero_f3: 'AI-agenttisi julkaisevat MCP:n kautta',
    landing_cta: 'Luo tilini'
  },
  nb: {
    metrics_sites: 'Nettsteder', metrics_live: 'Live', host_capacity: 'Verts­kapasitet',
    cpu: 'CPU', ram: 'RAM', disk: 'Disk', load: 'Last', cores: 'vCPU',
    filter_all: 'Alle', created: 'Live siden', last_visit: 'Siste besøk',
    visits_today: 'besøk i dag', never: 'aldri',
    admin_tab: 'Admin', host_setup: 'Verter', environment: 'Miljø', capacity: 'Kapasitet',
    git_sync: 'Git-synk', git_soon: 'Kommer snart: automatisk sikkerhetskopi av publiserte sider til et Git-repositorium.',
    tokens_count: 'tokens', sites_count: 'nettsteder', no_password: 'uten passord',
    select_user: 'Velg en bruker for å se vedkommendes nettsteder',
    hero_title: 'Nettstedet ditt online på sekunder',
    redeploy_btn: 'Deploy på nytt', confirm_redeploy: 'Bygg og restart containeren for {0}? (S3-data beholdes)', redeployed_ok: 'Deployet på nytt',
    hero_sub: 'on-internet distribuerer enhver HTML-side og gir den en live-URL — med redigering, versjonering og MCP for agentene dine.',
    hero_f1: 'Distribuer enhver HTML-side, få en live-URL',
    hero_f2: 'Rediger eller gi nytt navn uten omstart',
    hero_f3: 'AI-agentene dine distribuerer via MCP',
    landing_cta: 'Opprett min konto'
  },
  cs: {
    metrics_sites: 'Weby', metrics_live: 'Live', host_capacity: 'Kapacita hostitele',
    cpu: 'CPU', ram: 'RAM', disk: 'Disk', load: 'Zátěž', cores: 'vCPU',
    filter_all: 'Všichni', created: 'Live od', last_visit: 'Poslední návštěva',
    visits_today: 'návštěv dnes', never: 'nikdy',
    admin_tab: 'Admin', host_setup: 'Hostitelé', environment: 'Prostředí', capacity: 'Kapacita',
    git_sync: 'Git sync', git_soon: 'Již brzy: automatické zálohování publikovaných stránek do Git repozitáře.',
    tokens_count: 'tokenů', sites_count: 'webů', no_password: 'bez hesla',
    select_user: 'Vyberte uživatele a uvidíte jeho weby',
    hero_title: 'Váš web online během sekund',
    hero_sub: 'on-internet nasadí jakoukoli HTML stránku a dá jí živou URL — s úpravami, verzováním a MCP pro vaše agenty.',
    hero_f1: 'Nasaďte jakoukoli HTML stránku, získejte živou URL',
    hero_f2: 'Upravujte nebo přejmenovávejte bez nového nasazení',
    hero_f3: 'Vaši AI agenti nasazují přes MCP',
    landing_cta: 'Vytvořit můj účet'
  },
  sk: {
    metrics_sites: 'Weby', metrics_live: 'Live', host_capacity: 'Kapacita hostiteľa',
    cpu: 'CPU', ram: 'RAM', disk: 'Disk', load: 'Zaťaženie', cores: 'vCPU',
    filter_all: 'Všetci', created: 'Live od', last_visit: 'Posledná návšteva',
    visits_today: 'návštev dnes', never: 'nikdy',
    admin_tab: 'Admin', host_setup: 'Hostitelia', environment: 'Prostredie', capacity: 'Kapacita',
    git_sync: 'Git sync', git_soon: 'Čoskoro: automatické zálohovanie publikovaných webov do Git repozitára.',
    tokens_count: 'tokenov', sites_count: 'webov', no_password: 'bez hesla',
    select_user: 'Vyberte používateľa a uvidíte jeho weby',
    hero_title: 'Váš web online za pár sekúnd',
    hero_sub: 'on-internet nasadí akúkoľvek HTML stránku a dá jej živú URL — s úpravami, verzovaním a MCP pre vašich agentov.',
    hero_f1: 'Nasaďte akúkoľvek HTML stránku, získajte živú URL',
    hero_f2: 'Upravujte alebo premenúvajte bez nového nasadenia',
    hero_f3: 'Vaši AI agenti nasadzujú cez MCP',
    landing_cta: 'Vytvoriť môj účet'
  },
  hu: {
    metrics_sites: 'Webhelyek', metrics_live: 'Live', host_capacity: 'Gép kapacitása',
    cpu: 'CPU', ram: 'RAM', disk: 'Lemez', load: 'Terhelés', cores: 'vCPU',
    filter_all: 'Mind', created: 'Live ekkor óta:', last_visit: 'Utolsó látogatás',
    visits_today: 'látogatás ma', never: 'soha',
    admin_tab: 'Admin', host_setup: 'Gépek', environment: 'Környezet', capacity: 'Kapacitás',
    git_sync: 'Git szinkron', git_soon: 'Hamarosan: a publikált oldalak automatikus mentése Git-tárolóba.',
    tokens_count: 'token', sites_count: 'webhely', no_password: 'nincs jelszó',
    select_user: 'Válassz egy felhasználót a webhelyeinek megtekintéséhez',
    hero_title: 'A webhelyed másodpercek alatt online',
    hero_sub: 'az on-internet telepíti bármely HTML-oldalt és élő URL-t ad neki — szerkesztéssel, verziózással és MCP-vel az agentjeidnek.',
    hero_f1: 'Telepíts bármilyen HTML-oldalt, kapj élő URL-t',
    hero_f2: 'Szerkessz vagy nevezz át újratelepítés nélkül',
    hero_f3: 'AI-agentjeid MCP-n keresztül telepítenek',
    landing_cta: 'Fiók létrehozása'
  },
  ro: {
    metrics_sites: 'Site-uri', metrics_live: 'Live', host_capacity: 'Capacitatea hostului',
    cpu: 'CPU', ram: 'RAM', disk: 'Disc', load: 'Încărcare', cores: 'vCPU',
    filter_all: 'Toți', created: 'Live din', last_visit: 'Ultima vizită',
    visits_today: 'vizite azi', never: 'niciodată',
    admin_tab: 'Admin', host_setup: 'Hosturi', environment: 'Mediu', capacity: 'Capacitate',
    git_sync: 'Sync Git', git_soon: 'În curând: backup automat al paginilor publicate într-un depozit Git.',
    tokens_count: 'tokenuri', sites_count: 'site-uri', no_password: 'fără parolă',
    select_user: 'Selectează un utilizator pentru a-i vedea site-urile',
    hero_title: 'Site-ul tău, online în câteva secunde',
    hero_sub: 'on-internet implementează orice pagină HTML și îi dă un URL live — cu editare, versionare și MCP pentru agenții tăi.',
    hero_f1: 'Implementează orice pagină HTML, primești un URL live',
    hero_f2: 'Editează sau redenumiți fără reimplementare',
    hero_f3: 'Agenții tăi AI implementează prin MCP',
    landing_cta: 'Creează-mi contul'
  },
  bg: {
    metrics_sites: 'Сайтове', metrics_live: 'Live', host_capacity: 'Капацитет на хоста',
    cpu: 'CPU', ram: 'RAM', disk: 'Диск', load: 'Натоварване', cores: 'vCPU',
    filter_all: 'Всички', created: 'Live от', last_visit: 'Последно посещение',
    visits_today: 'посещения днес', never: 'никога',
    admin_tab: 'Админ', host_setup: 'Хостове', environment: 'Среда', capacity: 'Капацитет',
    git_sync: 'Git синхронизация', git_soon: 'Оскоро: автоматично резервно копие на публикуваните страници в Git хранилище.',
    tokens_count: 'токена', sites_count: 'сайта', no_password: 'без парола',
    select_user: 'Избери потребител, за да видиш сайтчето му',
    hero_title: 'Твоят сайт — онлайн за секунди',
    hero_sub: 'on-internet разгръща всяка HTML страница и ѝ дава жив URL — с редактиране, версиониране и MCP за агентите ти.',
    hero_f1: 'Разгърни всяка HTML страница, получи жив URL',
    hero_f2: 'Редактирай или преименувай без ново разгръщане',
    hero_f3: 'Твоите AI агенти разгръщат чрез MCP',
    landing_cta: 'Създай профила ми'
  },
  el: {
    metrics_sites: 'Sites', metrics_live: 'Live', host_capacity: 'Χωρητικότητα host',
    cpu: 'CPU', ram: 'RAM', disk: 'Δίσκος', load: 'Φόρτος', cores: 'vCPU',
    filter_all: 'Όλοι', created: 'Live από', last_visit: 'Τελευταία επίσκεψη',
    visits_today: 'επισκέψεις σήμερα', never: 'ποτέ',
    admin_tab: 'Admin', host_setup: 'Hosts', environment: 'Περιβάλλον', capacity: 'Χωρητικότητα',
    git_sync: 'Git sync', git_soon: 'Σύντομα: αυτόματη αντίγραφο ασφαλείας των σελίδων σε αποθήκη Git.',
    tokens_count: 'tokens', sites_count: 'sites', no_password: 'χωρίς κωδικό',
    select_user: 'Επίλεξε χρήστη για να δεις τα sites του',
    hero_title: 'Το site σου, online σε δευτερόλεπτα',
    hero_sub: 'Το on-internet αναπτύσσει οποιαδήποτε HTML σελίδα και της δίνει ζωντανό URL — με επεξεργασία, versioning και MCP για τους agents σου.',
    hero_f1: 'Ανάπτυξε οποιαδήποτε HTML σελίδα, πάρε ζωντανό URL',
    hero_f2: 'Επεξεργάσου ή μετονόμασε χωρίς επανανάπτυξη',
    hero_f3: 'Οι AI agents σου αναπτύσσουν μέσω MCP',
    landing_cta: 'Δημιουργία λογαριασμού'
  },
  hr: {
    metrics_sites: 'Web-mjesta', metrics_live: 'Live', host_capacity: 'Kapacitet hosta',
    cpu: 'CPU', ram: 'RAM', disk: 'Disk', load: 'Opterećenje', cores: 'vCPU',
    filter_all: 'Svi', created: 'Live od', last_visit: 'Posljednji posjet',
    visits_today: 'posjeta danas', never: 'nikad',
    admin_tab: 'Admin', host_setup: 'Hostovi', environment: 'Okruženje', capacity: 'Kapacitet',
    git_sync: 'Git sinkronizacija', git_soon: 'Uskoro: automatsko sigurnosno kopiranje objavljenih stranica u Git repozitorij.',
    tokens_count: 'tokena', sites_count: 'web-mjesta', no_password: 'bez lozinke',
    select_user: 'Odaberi korisnika da vidiš njegova web-mjesta',
    hero_title: 'Tvoje web-mjesto online u nekoliko sekundi',
    hero_sub: 'on-internet objavljuje bilo koju HTML stranicu i daje joj live URL — s uređivanjem, verzioniranjem i MCP-om za tvoje agente.',
    hero_f1: 'Objavi bilo koju HTML stranicu, dobij live URL',
    hero_f2: 'Uređuj ili preimenuj bez ponovnog objavljivanja',
    hero_f3: 'Tvoji AI agenti objavljuju putem MCP-a',
    landing_cta: 'Stvori moj račun'
  },
  sl: {
    metrics_sites: 'Spletišča', metrics_live: 'Live', host_capacity: 'Kapaciteta gostitelja',
    cpu: 'CPU', ram: 'RAM', disk: 'Disk', load: 'Obremenitev', cores: 'vCPU',
    filter_all: 'Vsi', created: 'Live od', last_visit: 'Zadnji obisk',
    visits_today: 'obiskov danes', never: 'nikoli',
    admin_tab: 'Admin', host_setup: 'Gostitelji', environment: 'Okolje', capacity: 'Kapaciteta',
    git_sync: 'Git sinhronizacija', git_soon: 'Kmalu: samodejno varnostno kopiranje objavljenih strani v Git repozitorij.',
    tokens_count: 'žetonov', sites_count: 'spletišč', no_password: 'brez gesla',
    select_user: 'Izberite uporabnika, da vidite njegova spletišča',
    hero_title: 'Vaše spletišče v nekaj sekundah online',
    hero_sub: 'on-internet objavi katero koli HTML stran in ji da živi URL — z urejanjem, verzioniranjem in MCP za vaše agente.',
    hero_f1: 'Objavite katero koli HTML stran, dobite živi URL',
    hero_f2: 'Urejajte ali preimenujte brez ponovne objave',
    hero_f3: 'Vaši AI agenti objavljajo prek MCP',
    landing_cta: 'Ustvari moj račun'
  },
  et: {
    metrics_sites: 'Saidid', metrics_live: 'Live', host_capacity: 'Hosti mahtuvus',
    cpu: 'CPU', ram: 'RAM', disk: 'Ketas', load: 'Koormus', cores: 'vCPU',
    filter_all: 'Kõik', created: 'Live alates', last_visit: 'Viimane külastus',
    visits_today: 'külastust täna', never: 'mitte kunagi',
    admin_tab: 'Haldus', host_setup: 'Hostid', environment: 'Keskkond', capacity: 'Mahtuvus',
    git_sync: 'Git-i sünkroonimine', git_soon: 'Varsti: avaldatud lehtede automaatne varundamine Git-i repositooriumisse.',
    tokens_count: 'tokenit', sites_count: 'saite', no_password: 'ilma salasõnata',
    select_user: 'Vali kasutaja, et näha tema saite',
    hero_title: 'Sinu sait võrgus sekunditega',
    hero_sub: 'on-internet avaldab mis tahes HTML-lehe ja annab talle reaalajas URL-i — redigeerimise, versioonihalduse ja MCP-ga sinu agentidele.',
    hero_f1: 'Avalda mis tahes HTML-leht, saa reaalajas URL',
    hero_f2: 'Redigeeri või nimeta ümber ilma uuesti avaldamata',
    hero_f3: 'Sinu AI-agendid avaldavad MCP kaudu',
    landing_cta: 'Loo minu konto'
  },
  lv: {
    metrics_sites: 'Vietnes', metrics_live: 'Live', host_capacity: 'Resursdatora ietilpība',
    cpu: 'CPU', ram: 'RAM', disk: 'Disks', load: 'Slodze', cores: 'vCPU',
    filter_all: 'Visi', created: 'Live kopš', last_visit: 'Pēdējais apmeklējums',
    visits_today: 'apmeklējumi šodien', never: 'nekad',
    admin_tab: 'Administrēšana', host_setup: 'Resursdatori', environment: 'Vide', capacity: 'Ietilpība',
    git_sync: 'Git sinhronizācija', git_soon: 'Drīzumā: publicēto lapu automātiska dublēšana Git repozitorijā.',
    tokens_count: 'tokeni', sites_count: 'vietnes', no_password: 'bez paroles',
    select_user: 'Izvēlies lietotāju, lai redzētu viņa vietnes',
    hero_title: 'Tava vietne tiešsaistē dažās sekundēs',
    hero_sub: 'on-internet izvieto jebkuru HTML lapu un piešķir tai live URL — ar rediģēšanu, versiju pārvaldību un MCP taviem aģentiem.',
    hero_f1: 'Izvieto jebkuru HTML lapu, saņem live URL',
    hero_f2: 'Rediģē vai pārsauc bez atkārtotas izvietošanas',
    hero_f3: 'Tavi MI aģenti izvieto caur MCP',
    landing_cta: 'Izveidot manu kontu'
  },
  lt: {
    metrics_sites: 'Svetainės', metrics_live: 'Live', host_capacity: 'Serverio talpa',
    cpu: 'CPU', ram: 'RAM', disk: 'Diskas', load: 'Apkrova', cores: 'vCPU',
    filter_all: 'Visi', created: 'Live nuo', last_visit: 'Paskutinis apsilankymas',
    visits_today: 'apsilankymų šiandien', never: 'niekada',
    admin_tab: 'Administravimas', host_setup: 'Serveriai', environment: 'Aplinka', capacity: 'Talpa',
    git_sync: 'Git sinchronizavimas', git_soon: 'Netrukus: publikuotų svetainių automatinis atsarginis kopijavimas į Git saugyklą.',
    tokens_count: 'tokenų', sites_count: 'svetainių', no_password: 'be slaptažodžio',
    select_user: 'Pasirink naudotoją, kad pamatytum jo svetaines',
    hero_title: 'Tavo svetainė — internete per kelias sekundes',
    hero_sub: 'on-internet įdiegia bet kurį HTML puslapį ir suteikia jam gyvą URL — su redagavimu, versijavimu ir MCP tavo agentams.',
    hero_f1: 'Įdiek bet kurį HTML puslapį, gauk gyvą URL',
    hero_f2: 'Redaguok arba pervardink be pakartotinio įdiegimo',
    hero_f3: 'Tavo DI agentai diegia per MCP',
    landing_cta: 'Sukurti mano paskyrą'
  },
  mt: {
    metrics_sites: 'Siti', metrics_live: 'Live', host_capacity: 'Kapaċità tal-host',
    cpu: 'CPU', ram: 'RAM', disk: 'Disk', load: 'Tagħbija', cores: 'vCPU',
    filter_all: 'Kollha', created: 'Live mill-', last_visit: 'L-aħħar viżita',
    visits_today: 'viżiti illum', never: 'qatt',
    admin_tab: 'Ammin', host_setup: 'Hosts', environment: 'Ambjent', capacity: 'Kapaċità',
    git_sync: 'Sinkronizzazzjoni Git', git_soon: 'Dalwaqt: backup awtomatiku tal-paġni ppubblikati f\'repositorju Git.',
    tokens_count: 'tokens', sites_count: 'siti', no_password: 'mingħajr password',
    select_user: 'Agħżel utent biex tara s-siti tiegħu',
    hero_title: 'Is-sit tiegħek, online f\'sekondi',
    hero_sub: 'on-internet jiddistribwixxi kwalunkwe paġna HTML u jagħtiha URL live — b\'modifika, versioning u MCP għall-aġenti tiegħek.',
    hero_f1: 'Iddistribwixxi kwalunkwe paġna HTML, ikseb URL live',
    hero_f2: 'Immodifika jew ibdel l-isem mingħajr ma tiddistribwixxi mill-ġdid',
    hero_f3: 'L-aġenti AI tiegħek jiddistribwixxu permezz ta\' MCP',
    landing_cta: 'Oħloq il-kont tiegħi'
  },
  ga: {
    metrics_sites: 'Suíomhanna', metrics_live: 'Live', host_capacity: 'Cumas an óstaigh',
    cpu: 'CPU', ram: 'RAM', disk: 'Diosca', load: 'Achraic', cores: 'vCPU',
    filter_all: 'Gach duine', created: 'Live ó', last_visit: 'Cuairt dheireanach',
    visits_today: 'cuairt inniu', never: 'riamh',
    admin_tab: 'Riarachán', host_setup: 'Óstaigh', environment: 'Timpeallacht', capacity: 'Cumas',
    git_sync: 'Sioncronú Git', git_soon: 'Go luath: cúltaca uathoibríoch de na leathanaigh fhoilsithe i stór Git.',
    tokens_count: 'tokens', sites_count: 'suíomhanna', no_password: 'gan pasfhocal',
    select_user: 'Roghnaigh úsáideoir chun a shuíomhanna a fheiceáil',
    hero_title: 'Do shuíomh ar líne i soicindí',
    hero_sub: 'cuireann on-internet leathanach HTML ar líne agus thugann sé URL beo dó — le heagrú, leasú agus MCP do do chuid agents.',
    hero_f1: 'Cuir leathanach HTML ar líon, faigh URL beo',
    hero_f2: 'Cuir in eagar nó athainmnigh gan ath-sceitheadh',
    hero_f3: 'Do agents AI a scaipeann trí MCP',
    landing_cta: 'Cruthaigh mo chuntas'
  }
});

// --- onboarding & tokens : copier / renouveler ---
const I18N_C2 = {
  en: { copy: 'Copy', rotate: 'Rotate', back: 'Back', your_token: 'Your token',
    token_exists: 'You already have a "{0}" token', token_exists_hint: 'You can rotate it: the old value stops working immediately and the new one is shown once. If the current setup works, keep it and go back.', rotate_token_btn: 'Rotate token', config_for: 'Configuration for {0}', agent_sub_cli: 'On your machine', agent_sub_web: 'In the browser', agent_sub_claude: 'Desktop & web', agent_sub_gemini: 'Terminal', agent_sub_codex: 'Terminal',
    agent_sub_mistral: 'CLI and web', agent_sub_chatgpt: 'Custom connector',
    agent_cli_title: 'CLI \u2014 ~/.vibe/config.toml', agent_web_title: 'Web \u2014 custom connector',
    mistral_cli_instr: 'Add this block AT THE END of ~/.vibe/config.toml (never in the middle):',
    claude_web_title: 'claude.ai \u2014 custom connector',
    mw1: 'Open Vibe web: Connectors \u25b8 Add custom connector.', mw2: 'Server URL:', mw3: 'Authentication: API Token \u2014 header value:',
    cw1: 'Open claude.ai: Settings \u25b8 Connectors \u25b8 Add custom connector.', cw2: 'Connector name:', cw3: 'MCP server URL:', cw4: 'Custom header \u2014 name: Authorization, value:',
    claude_code_title: 'Claude Code \u2014 CLI', claude_code_instr: 'In a terminal (one line):',
    chatgpt_web_title: 'ChatGPT \u2014 web & app',
    cg1: 'Open chatgpt.com: Settings \u25b8 Connectors \u25b8 Advanced (developer mode on).', cg2: 'Create a new connector \u2014 name:', cg3: 'MCP server URL:', cg4: 'Authentication: API key \u2014 header name: Authorization, value:',
    codex_title: 'Codex \u2014 CLI', codex_instr: 'In ~/.codex/config.toml:',
    step_usage: '3 \u00b7 Usage', see_usage: 'How do I use it with my agent?',
    usage_title: 'Talk to your agent', usage_intro: 'These become MCP calls automatically:',
    u_deploy: '\u201cPut this site online\u201d', u_d_deploy: 'deploy a page, get its public URL',
    u_update: '\u201cChange the title of my site X to \u2026\u201d', u_d_update: 'updated in place, no redeploy',
    u_rename: '\u201cRename my site X to Y\u201d', u_d_rename: 'the new name becomes the new URL',
    u_list: '\u201cShow me my sites\u201d', u_d_list: 'your sites and their URLs',
    u_archive: '\u201cDelete my site X\u201d', u_d_archive: 'archived in Git \u2014 recoverable',
    u_restore: '\u201cRestore my site X\u201d', u_d_restore: 'relaunched from the archive',
    u_quota: '\u201cHow many sites do I have left?\u201d', u_d_quota: 'your count, quota and remaining slots',
    usage_quota_title: 'Quotas', usage_quota_txt: 'An admin sets your maximum number of sites. At the limit, new deployments are refused with an explicit error \u2014 archive or delete a site to free a slot, or ask your admin for more.',
    usage_panel_txt: 'Everything is visible in the panel: sites, archives, sessions and tokens.',
    usage_ready: 'You are all set \u2014 close this page and just ask your agent.', confirm_rotate_token: 'Rotate the token {0} of {1}? The old token stops working immediately.' },
  fr: { copy: 'Copier', rotate: 'Renouveler', back: 'Retour', your_token: 'Ton token',
    token_exists: 'Tu as déjà un token « {0} »', token_exists_hint: 'Tu peux le renouveler : l\'ancienne valeur cessera immédiatement de marcher et la nouvelle sera affichée une seule fois. Si ta config actuelle fonctionne, garde-la et reviens en arrière.', rotate_token_btn: 'Renouveler le token', config_for: 'Configuration pour {0}', agent_sub_cli: 'Sur ta machine', agent_sub_web: 'Dans le navigateur', agent_sub_claude: 'Bureau et web', agent_sub_gemini: 'Terminal', agent_sub_codex: 'Terminal',
    agent_sub_mistral: 'CLI et web', agent_sub_chatgpt: 'Connecteur personnalis\u00e9',
    agent_cli_title: 'CLI \u2014 ~/.vibe/config.toml', agent_web_title: 'Web \u2014 connecteur personnalis\u00e9',
    mistral_cli_instr: 'Ajoute ce bloc \u00e0 la FIN de ~/.vibe/config.toml (jamais au milieu) :',
    claude_web_title: 'claude.ai \u2014 connecteur personnalis\u00e9',
    mw1: 'Ouvre Vibe web : Connecteurs \u25b8 Ajouter un connecteur personnalis\u00e9.', mw2: 'URL du serveur :', mw3: 'Authentification : API Token \u2014 valeur du header :',
    cw1: 'Ouvre claude.ai : Param\u00e8tres \u25b8 Connecteurs \u25b8 Ajouter un connecteur personnalis\u00e9.', cw2: 'Nom du connecteur :', cw3: 'URL du serveur MCP :', cw4: 'Custom header \u2014 nom : Authorization, valeur :',
    claude_code_title: 'Claude Code \u2014 CLI', claude_code_instr: 'Dans un terminal (une seule ligne) :',
    chatgpt_web_title: 'ChatGPT \u2014 web et app',
    cg1: 'Ouvre chatgpt.com : Param\u00e8tres \u25b8 Connecteurs \u25b8 Avanc\u00e9 (mode d\u00e9veloppeur activ\u00e9).', cg2: 'Cr\u00e9e un nouveau connecteur \u2014 nom :', cg3: 'URL du serveur MCP :', cg4: 'Authentification : cl\u00e9 d\u0027API \u2014 nom du header : Authorization, valeur :',
    codex_title: 'Codex \u2014 CLI', codex_instr: 'Dans ~/.codex/config.toml :',
    step_usage: '3 \u00b7 Usage', see_usage: 'Comment l\'utiliser avec mon agent ?',
    usage_title: 'Parle \u00e0 ton agent', usage_intro: 'Ces demandes deviennent des appels MCP automatiquement :',
    u_deploy: '\u00ab Mets ce site en ligne \u00bb', u_d_deploy: 'd\u00e9ploie une page, donne son URL publique',
    u_update: '\u00ab Change le titre de mon site X en \u2026 \u00bb', u_d_update: 'mis \u00e0 jour en place, sans red\u00e9ploiement',
    u_rename: '\u00ab Renomme mon site X en Y \u00bb', u_d_rename: 'le nouveau nom devient la nouvelle URL',
    u_list: '\u00ab Montre-moi mes sites \u00bb', u_d_list: 'tes sites et leurs URLs',
    u_archive: '\u00ab Supprime mon site X \u00bb', u_d_archive: 'archiv\u00e9 dans Git \u2014 r\u00e9cup\u00e9rable',
    u_restore: '\u00ab Restaure mon site X \u00bb', u_d_restore: 'relanc\u00e9 depuis l\'archive',
    u_quota: '\u00ab Combien de sites me reste-t-il ? \u00bb', u_d_quota: 'ton compte, ton quota et tes places restantes',
    usage_quota_title: 'Quotas', usage_quota_txt: 'Un admin fixe ton nombre maximum de sites. \u00c0 la limite, tout nouveau d\u00e9ploiement est refus\u00e9 avec un message explicite \u2014 archive ou supprime un site pour lib\u00e9rer une place, ou demande une hausse \u00e0 ton admin.',
    usage_panel_txt: 'Tout est visible dans le panel : sites, archives, sessions et tokens.',
    usage_ready: 'Tu es pr\u00eat \u2014 ferme cette page et demande simplement \u00e0 ton agent.', confirm_rotate_token: 'Renouveler le token {0} de {1} ? L\'ancien token cesse immédiatement de fonctionner.' },
  de: { copy: 'Kopieren', rotate: 'Erneuern', back: 'Zurück', your_token: 'Dein Token', config_for: 'Konfiguration für {0}', agent_sub_cli: 'Auf deinem Rechner', agent_sub_web: 'Im Browser', agent_sub_claude: 'Desktop-App', agent_sub_gemini: 'Terminal', agent_sub_codex: 'Terminal', confirm_rotate_token: 'Token {0} von {1} erneuern? Das alte Token funktioniert sofort nicht mehr.' },
  es: { copy: 'Copiar', rotate: 'Renovar', back: 'Atrás', your_token: 'Tu token', config_for: 'Configuración para {0}', agent_sub_cli: 'En tu máquina', agent_sub_web: 'En el navegador', agent_sub_claude: 'Aplicación de escritorio', agent_sub_gemini: 'Terminal', agent_sub_codex: 'Terminal', confirm_rotate_token: '¿Renovar el token {0} de {1}? El token antiguo deja de funcionar inmediatamente.' },
  it: { copy: 'Copia', rotate: 'Rinnova', back: 'Indietro', your_token: 'Il tuo token', config_for: 'Configurazione per {0}', agent_sub_cli: 'Sul tuo computer', agent_sub_web: 'Nel browser', agent_sub_claude: 'App desktop', agent_sub_gemini: 'Terminale', agent_sub_codex: 'Terminale', confirm_rotate_token: 'Rinnovare il token {0} di {1}? Il vecchio token smette subito di funzionare.' },
  pt: { copy: 'Copiar', rotate: 'Renovar', back: 'Voltar', your_token: 'O teu token', config_for: 'Configuração para {0}', agent_sub_cli: 'Na tua máquina', agent_sub_web: 'No browser', agent_sub_claude: 'Aplicação de desktop', agent_sub_gemini: 'Terminal', agent_sub_codex: 'Terminal', confirm_rotate_token: 'Renovar o token {0} de {1}? O token antigo deixa de funcionar imediatamente.' },
  nl: { copy: 'Kopiëren', rotate: 'Vernieuwen', back: 'Terug', your_token: 'Je token', config_for: 'Configuratie voor {0}', agent_sub_cli: 'Op je machine', agent_sub_web: 'In de browser', agent_sub_claude: 'Desktop-app', agent_sub_gemini: 'Terminal', agent_sub_codex: 'Terminal', confirm_rotate_token: 'Token {0} van {1} vernieuwen? De oude token werkt direct niet meer.' },
  pl: { copy: 'Kopiuj', rotate: 'Odnów', back: 'Wstecz', your_token: 'Twój token', config_for: 'Konfiguracja dla {0}', agent_sub_cli: 'Na Twoim komputerze', agent_sub_web: 'W przeglądarce', agent_sub_claude: 'Aplikacja desktop', agent_sub_gemini: 'Terminal', agent_sub_codex: 'Terminal', confirm_rotate_token: 'Odnowić token {0} użytkownika {1}? Stary token natychmiast przestanie działać.' },
  sv: { copy: 'Kopiera', rotate: 'Förnya', back: 'Tillbaka', your_token: 'Din token', config_for: 'Konfiguration för {0}', agent_sub_cli: 'På din maskin', agent_sub_web: 'I webbläsaren', agent_sub_claude: 'Skrivbordsapp', agent_sub_gemini: 'Terminal', agent_sub_codex: 'Terminal', confirm_rotate_token: 'Förnya token {0} för {1}? Den gamla token slutar fungera omedelbart.' },
  da: { copy: 'Kopiér', rotate: 'Forny', back: 'Tilbage', your_token: 'Din token', config_for: 'Konfiguration til {0}', agent_sub_cli: 'På din maskine', agent_sub_web: 'I browseren', agent_sub_claude: 'Skrivebordsapp', agent_sub_gemini: 'Terminal', agent_sub_codex: 'Terminal', confirm_rotate_token: 'Forny token {0} for {1}? Den gamle token holder straks op med at virke.' },
  fi: { copy: 'Kopioi', rotate: 'Uudista', back: 'Takaisin', your_token: 'Tokenisi', config_for: 'Määritys ({0})', agent_sub_cli: 'Koneellasi', agent_sub_web: 'Selaimessa', agent_sub_claude: 'Työpöytäsovellus', agent_sub_gemini: 'Pääte', agent_sub_codex: 'Pääte', confirm_rotate_token: 'Uudistetaanko käyttäjän {1} token {0}? Vanha token lakkaa toimimasta heti.' },
  nb: { copy: 'Kopier', rotate: 'Forny', back: 'Tilbake', your_token: 'Tokenen din', config_for: 'Konfigurasjon for {0}', agent_sub_cli: 'På maskinen din', agent_sub_web: 'I nettleseren', agent_sub_claude: 'Skrivebordsapp', agent_sub_gemini: 'Terminal', agent_sub_codex: 'Terminal', confirm_rotate_token: 'Forny token {0} for {1}? Den gamle tokenen slutter umiddelbart å virke.' },
  cs: { copy: 'Kopírovat', rotate: 'Obnovit', back: 'Zpět', your_token: 'Váš token', config_for: 'Konfigurace pro {0}', agent_sub_cli: 'Na vašem počítači', agent_sub_web: 'V prohlížeči', agent_sub_claude: 'Desktopová aplikace', agent_sub_gemini: 'Terminál', agent_sub_codex: 'Terminál', confirm_rotate_token: 'Obnovit token {0} uživatele {1}? Starý token okamžitě přestane fungovat.' },
  sk: { copy: 'Kopírovať', rotate: 'Obnoviť', back: 'Späť', your_token: 'Váš token', config_for: 'Konfigurácia pre {0}', agent_sub_cli: 'Na vašom počítači', agent_sub_web: 'V prehliadači', agent_sub_claude: 'Desktopová aplikácia', agent_sub_gemini: 'Terminál', agent_sub_codex: 'Terminál', confirm_rotate_token: 'Obnoviť token {0} používateľa {1}? Starý token okamžite prestane fungovať.' },
  hu: { copy: 'Másolás', rotate: 'Megújítás', back: 'Vissza', your_token: 'A tokened', config_for: 'Konfiguráció ({0})', agent_sub_cli: 'A gépeden', agent_sub_web: 'A böngészőben', agent_sub_claude: 'Asztali alkalmazás', agent_sub_gemini: 'Terminál', agent_sub_codex: 'Terminál', confirm_rotate_token: 'Megújítod {1} {0} tokenjét? A régi token azonnal leáll.' },
  ro: { copy: 'Copiază', rotate: 'Reînnoiește', back: 'Înapoi', your_token: 'Tokenul tău', config_for: 'Configurație pentru {0}', agent_sub_cli: 'Pe calculatorul tău', agent_sub_web: 'În browser', agent_sub_claude: 'Aplicație desktop', agent_sub_gemini: 'Terminal', agent_sub_codex: 'Terminal', confirm_rotate_token: 'Reînnoiești tokenul {0} al lui {1}? Vechiul token încetează imediat să funcționeze.' },
  bg: { copy: 'Копирай', rotate: 'Поднови', back: 'Назад', your_token: 'Твоят токен', config_for: 'Конфигурация за {0}', agent_sub_cli: 'На твоята машина', agent_sub_web: 'В браузъра', agent_sub_claude: 'Десктоп приложение', agent_sub_gemini: 'Терминал', agent_sub_codex: 'Терминал', confirm_rotate_token: 'Подновиш ли токена {0} на {1}? Старият токен спира да работи веднага.' },
  el: { copy: 'Αντιγραφή', rotate: 'Ανανέωση', back: 'Πίσω', your_token: 'Το token σου', config_for: 'Διαμόρφωση για {0}', agent_sub_cli: 'Στο μηχάνημά σου', agent_sub_web: 'Στο πρόγραμμα περιήγησης', agent_sub_claude: 'Εφαρμογή desktop', agent_sub_gemini: 'Terminal', agent_sub_codex: 'Terminal', confirm_rotate_token: 'Ανανέωση token {0} του {1}; Το παλιό token σταματά αμέσως να λειτουργεί.' },
  hr: { copy: 'Kopiraj', rotate: 'Obnovi', back: 'Natrag', your_token: 'Tvoj token', config_for: 'Konfiguracija za {0}', agent_sub_cli: 'Na tvom računalu', agent_sub_web: 'U pregledniku', agent_sub_claude: 'Desktop aplikacija', agent_sub_gemini: 'Terminal', agent_sub_codex: 'Terminal', confirm_rotate_token: 'Obnoviti token {0} korisnika {1}? Stari token odmah prestaje raditi.' },
  sl: { copy: 'Kopiraj', rotate: 'Obnovi', back: 'Nazaj', your_token: 'Tvoj žeton', config_for: 'Konfiguracija za {0}', agent_sub_cli: 'Na tvojem računalniku', agent_sub_web: 'V brskalniku', agent_sub_claude: 'Namizna aplikacija', agent_sub_gemini: 'Terminal', agent_sub_codex: 'Terminal', confirm_rotate_token: 'Obnoviti žeton {0} uporabnika {1}? Stari žeton takoj preneha delovati.' },
  et: { copy: 'Kopeeri', rotate: 'Uuenda', back: 'Tagasi', your_token: 'Sinu token', config_for: 'Seadistus ({0})', agent_sub_cli: 'Sinu masinas', agent_sub_web: 'Brauseris', agent_sub_claude: 'Töölauarakendus', agent_sub_gemini: 'Terminal', agent_sub_codex: 'Terminal', confirm_rotate_token: 'Uuendada kasutaja {1} token {0}? Vana token lakkab kohe töötamast.' },
  lv: { copy: 'Kopēt', rotate: 'Atjaunot', back: 'Atpakaļ', your_token: 'Tavs tokens', config_for: 'Konfigurācija {0}', agent_sub_cli: 'Uz tava datora', agent_sub_web: 'Pārlūkā', agent_sub_claude: 'Darbvirsmas lietotne', agent_sub_gemini: 'Terminālis', agent_sub_codex: 'Terminālis', confirm_rotate_token: 'Atjaunot {1} token {0}? Vecais tokens uzreiz pārstāj darboties.' },
  lt: { copy: 'Kopijuoti', rotate: 'Atnaujinti', back: 'Atgal', your_token: 'Tavo token', config_for: 'Konfigūracija ({0})', agent_sub_cli: 'Tavo kompiuteryje', agent_sub_web: 'Naršyklėje', agent_sub_claude: 'Darbalaukio programa', agent_sub_gemini: 'Terminalas', agent_sub_codex: 'Terminalas', confirm_rotate_token: 'Atnaujinti {1} token {0}? Senas tokenas iškart nustoja veikti.' },
  mt: { copy: 'Ikkopja', rotate: 'Irrinova', back: 'Lura', your_token: 'It-token tiegħek', config_for: 'Konfigurazzjoni għal {0}', agent_sub_cli: 'Fuq il-magna tiegħek', agent_sub_web: 'Fil-browser', agent_sub_claude: 'App desktop', agent_sub_gemini: 'Terminal', agent_sub_codex: 'Terminal', confirm_rotate_token: 'Tirrinova t-token {0} ta\' {1}? It-token l-antik jieqaf jaħdem minnufih.' },
  ga: { copy: 'Cóipeáil', rotate: 'Athnua', back: 'Siar', your_token: 'Do token', config_for: 'Cumraíocht do {0}', agent_sub_cli: 'Ar do ríomhaire', agent_sub_web: 'Sa bhrabhsálaí', agent_sub_claude: 'Aip deisce', agent_sub_gemini: 'Teirminéal', agent_sub_codex: 'Teirminéal', confirm_rotate_token: 'Athnuachan ar token {0} {1}? Stopann an sean-token láithreach.' }
};
for (const [code, dict] of Object.entries(I18N_C2)) {
  if (I18N[code]) Object.assign(I18N[code], dict);
}

// --- visibilité des sites ---
const I18N_C4 = {
  en: { public: 'Public', private: 'Private' }, fr: { public: 'Public', private: 'Privé' },
  de: { public: 'Öffentlich', private: 'Privat' }, es: { public: 'Público', private: 'Privado' },
  it: { public: 'Pubblico', private: 'Privato' }, pt: { public: 'Público', private: 'Privado' },
  nl: { public: 'Openbaar', private: 'Privé' }, pl: { public: 'Publiczny', private: 'Prywatny' },
  sv: { public: 'Publik', private: 'Privat' }, da: { public: 'Offentlig', private: 'Privat' },
  fi: { public: 'Julkinen', private: 'Yksityinen' }, nb: { public: 'Offentlig', private: 'Privat' },
  cs: { public: 'Veřejný', private: 'Soukromý' }, sk: { public: 'Verejný', private: 'Súkromný' },
  hu: { public: 'Nyilvános', private: 'Privát' }, ro: { public: 'Public', private: 'Privat' },
  bg: { public: 'Публичен', private: 'Частен' }, el: { public: 'Δημόσιο', private: 'Ιδιωτικό' },
  hr: { public: 'Javan', private: 'Privatan' }, sl: { public: 'Javen', private: 'Zaseben' },
  et: { public: 'Avalik', private: 'Privaatne' }, lv: { public: 'Publisks', private: 'Privāts' },
  lt: { public: 'Viešas', private: 'Privatus' }, mt: { public: 'Pubbliku', private: 'Privat' },
  ga: { public: 'Poiblí', private: 'Príobháideach' }
};
for (const [code, dict] of Object.entries(I18N_C4)) {
  if (I18N[code]) Object.assign(I18N[code], dict);
}

// --- fin de vie des tokens (#11) ---
const I18N_C5 = {
  en: { expires: 'expires' }, fr: { expires: 'expire' },
  de: { expires: 'läuft ab' }, es: { expires: 'caduca' },
  it: { expires: 'scade' }, pt: { expires: 'expira' },
  nl: { expires: 'verloopt' }, pl: { expires: 'wygasa' },
  sv: { expires: 'upphör' }, da: { expires: 'udløber' },
  fi: { expires: 'vanhenee' }, nb: { expires: 'utløper' },
  cs: { expires: 'vyprší' }, sk: { expires: 'vyprší' },
  hu: { expires: 'lejár' }, ro: { expires: 'expiră' },
  bg: { expires: 'изтича' }, el: { expires: 'λήγει' },
  hr: { expires: 'ističe' }, sl: { expires: 'poteče' },
  et: { expires: 'aegub' }, lv: { expires: 'beidzas' },
  lt: { expires: 'baigiasi' }, mt: { expires: 'jispiċċa' },
  ga: { expires: 'in éag' }
};
for (const [code, dict] of Object.entries(I18N_C5)) {
  if (I18N[code]) Object.assign(I18N[code], dict);
}

// --- vue admin users (tableau filtrable) ---
const I18N_C6 = {
  en: { search_user: 'Search user or email…', all_roles: 'All roles', all_profiles: 'All profiles',
    sort_name: 'Sort: name', sort_sites: 'Sort: sites', sort_storage: 'Sort: storage', sort_sessions: 'Sort: sessions',
    col_user: 'User', col_profile: 'Profile', col_role: 'Role', col_sessions: 'Sessions', col_sites: 'Sites', col_storage: 'Storage', col_tokens: 'Tokens', col_actions: 'Actions',
    status: 'Status', live: 'live', down: 'down' },
  fr: { search_user: 'Rechercher un user ou un email…', all_roles: 'Tous les rôles', all_profiles: 'Tous les profils',
    sort_name: 'Tri : nom', sort_sites: 'Tri : sites', sort_storage: 'Tri : stockage', sort_sessions: 'Tri : sessions',
    col_user: 'Utilisateur', col_profile: 'Profil', col_role: 'Rôle', col_sessions: 'Sessions', col_sites: 'Sites', col_storage: 'Stockage', col_tokens: 'Tokens', col_actions: 'Actions',
    status: 'Statut', live: 'en ligne', down: 'arrêté' }
};
for (const [code, dict] of Object.entries(I18N_C6)) {
  if (I18N[code]) Object.assign(I18N[code], dict);
}

// --- cards users : statuts de sites ---
const I18N_C7 = {
  en: { archived: 'archived', shared: 'shared' },
  fr: { archived: 'archivé', shared: 'partagé' }
};
for (const [code, dict] of Object.entries(I18N_C7)) {
  if (I18N[code]) Object.assign(I18N[code], dict);
}

// --- ADR-0013 : apps, profils split ---
const I18N_C8 = {
  en: { apps: 'apps', col_static: 'Static', col_apps: 'Apps', prompt_profile_apps: 'Max apps for {0} (empty = unlimited):' },
  fr: { apps: 'apps', col_static: 'Statiques', col_apps: 'Apps', prompt_profile_apps: 'Nb max d\'apps pour {0} (vide = illimité) :' }
};
for (const [code, dict] of Object.entries(I18N_C8)) {
  if (I18N[code]) Object.assign(I18N[code], dict);
}

// --- tokens scopés de partage (ADR-0013) ---
const I18N_C9 = {
  en: { access_token_once: 'API/MCP access token — copy it now, it is shown only once (also sent by email).', rollout_token: 'Rollout token', token_rollout: 'Token rolled out — new value shown once, old revoked' },
  fr: { access_token_once: 'Token d\'accès API/MCP — copiez-le maintenant, affiché une seule fois (aussi envoyé par email).', rollout_token: 'Renouveler le token', token_rollout: 'Token renouvelé — nouvelle valeur affichée une fois, ancienne révoquée' }
};
for (const [code, dict] of Object.entries(I18N_C9)) {
  if (I18N[code]) Object.assign(I18N[code], dict);
}

const I18N_C10 = {
  en: { access_page_link: 'API/MCP access page (token revealed there, never in clear)' },
  fr: { access_page_link: 'Page d\'accès API/MCP (le token y est révélé, jamais en clair)' }
};
for (const [code, dict] of Object.entries(I18N_C10)) {
  if (I18N[code]) Object.assign(I18N[code], dict);
}

// --- onglet Deployments : sections + accès ---
const I18N_C11 = {
  en: { sec_apps: 'Apps', sec_archived: 'Archived', no_apps: 'No apps yet.', no_archived: 'Nothing archived.',
    access_details: 'Details & access', public_hint: 'Anyone with the link can view it.', private_hint: 'Only the accounts you share with can access it.',
    mcp_needs_token_public: 'MCP endpoint always requires a token, even on a public app: create a shareable access link.', access_link_btn: 'Create access link',
    restored: 'Site restored', make_public: 'Make public', make_private: 'Make private' },
  fr: { sec_apps: 'Apps', sec_archived: 'Archivés', no_apps: 'Aucune app pour le moment.', no_archived: 'Rien d\'archivé.',
    access_details: 'Détails & accès', public_hint: 'Toute personne avec le lien peut la voir.', private_hint: 'Seuls les comptes avec qui vous partagez y ont accès.',
    mcp_needs_token_public: 'Le endpoint MCP exige toujours un token, même sur une app publique : créez un lien d\'accès partageable.', access_link_btn: 'Créer un lien d\'accès',
    restored: 'Site restauré', make_public: 'Rendre public', make_private: 'Rendre privé' }
};
for (const [code, dict] of Object.entries(I18N_C11)) {
  if (I18N[code]) Object.assign(I18N[code], dict);
}

const I18N_C12 = {
  en: { publish_preview: 'Publish preview', discard_preview: 'Discard preview', published_preview: 'Preview published to the live site', discarded_preview: 'Preview discarded', confirm_discard_preview: 'Discard the preview of {0}? The live site is untouched.' },
  fr: { publish_preview: 'Publier la preview', discard_preview: 'Jeter la preview', published_preview: 'Preview publiée sur le site live', discarded_preview: 'Preview jetée', confirm_discard_preview: 'Jeter la preview de {0} ? Le site live est intact.' }
};
for (const [code, dict] of Object.entries(I18N_C12)) {
  if (I18N[code]) Object.assign(I18N[code], dict);
}

const I18N_C13 = {
  en: { share_login_btn: 'I already have an account — log in', create_account_btn: 'Create an account with {0}', open_with_account: 'Open with my account ({0})', share_account_mismatch: 'You are logged in as {0}, but this link was sent to {1} — opening will grant access to your account too.' },
  fr: { share_login_btn: 'J\'ai déjà un compte — me connecter', create_account_btn: 'Créer un compte avec {0}', open_with_account: 'Ouvrir avec mon compte ({0})', share_account_mismatch: 'Vous êtes connecté en tant que {0}, mais ce lien a été envoyé à {1} — l\'ouverture donnera aussi accès à votre compte.' }
};
for (const [code, dict] of Object.entries(I18N_C13)) {
  if (I18N[code]) Object.assign(I18N[code], dict);
}

// --- public vitrine on the apex (E1 phase 3, #53) ---
const I18N_C14 = {
  en: { vitrine_hero_title: 'One platform to publish, share and drive with your agents',
    vitrine_hero_sub: 'on-internet gives every page and app its own live subdomain, with in-place editing, versioning, access sharing and an MCP endpoint your AI agents can call.',
    vitrine_uc_title: 'What people build on it',
    vitrine_uc1: 'Personal sites and portfolios',
    vitrine_uc1d: 'Publish any HTML page and get a clean https://<name>.on-internet.cloud URL in seconds.',
    vitrine_uc2: 'Team microsites and previews',
    vitrine_uc2d: 'Share a private preview link with the accounts you choose, no deploy pipeline needed.',
    vitrine_uc3: 'Agent-driven apps',
    vitrine_uc3d: 'Expose an MCP endpoint so your AI agents create, update and monitor your sites on their own.',
    vitrine_cta_signin: 'Sign in to publish',
    vitrine_signin_title: 'Sign in to your space',
    vitrine_invite_hint: 'No account yet? Ask an administrator for an invitation.',
    vitrine_footer: 'on-internet — your corner of the internet' },
  fr: { vitrine_hero_title: 'Une plateforme pour publier, partager et piloter avec tes agents',
    vitrine_hero_sub: 'on-internet donne à chaque page et app son propre sous-domaine live, avec édition en place, versioning, partage d\'accès et un endpoint MCP appelable par tes agents IA.',
    vitrine_uc_title: 'Ce qu\'on y construit',
    vitrine_uc1: 'Sites perso et portfolios',
    vitrine_uc1d: 'Publie n\'importe quelle page HTML et reçois une URL propre https://<name>.on-internet.cloud en quelques secondes.',
    vitrine_uc2: 'Microsites d\'équipe et previews',
    vitrine_uc2d: 'Partage un lien de preview privé avec les comptes de ton choix, sans pipeline de déploiement.',
    vitrine_uc3: 'Apps pilotées par agents',
    vitrine_uc3d: 'Expose un endpoint MCP pour que tes agents IA créent, mettent à jour et surveillent tes sites en autonomie.',
    vitrine_cta_signin: 'Connecte-toi pour publier',
    vitrine_signin_title: 'Connecte-toi à ton espace',
    vitrine_invite_hint: 'Pas encore de compte ? Demande une invitation à un administrateur.',
    vitrine_footer: 'on-internet — ton coin d\'internet' }
};
for (const [code, dict] of Object.entries(I18N_C14)) {
  if (I18N[code]) Object.assign(I18N[code], dict);
}

// --- shared language-menu metadata (flags + native names), E1 phase 3 (#53).
// Defined here (ui/i18n-* is the only French-tolerant place) so that pages
// without the panel's inline copy (the public vitrine) can reuse them.
const LANG_FLAGS = { en: '\u{1F1EC}\u{1F1E7}', fr: '\u{1F1EB}\u{1F1F7}', de: '\u{1F1E9}\u{1F1EA}', es: '\u{1F1EA}\u{1F1F8}', it: '\u{1F1EE}\u{1F1F9}', pt: '\u{1F1E5}\u{1F1F9}', nl: '\u{1F1F3}\u{1F1F1}', pl: '\u{1F1F5}\u{1F1F1}', sv: '\u{1F1F8}\u{1F1EA}', da: '\u{1F1E9}\u{1F1B0}', fi: '\u{1F1EB}\u{1F1EE}', nb: '\u{1F1F3}\u{1F1F4}', cs: '\u{1F1E8}\u{1F1FF}', sk: '\u{1F1F8}\u{1F1F0}', hu: '\u{1F1ED}\u{1F1FA}', ro: '\u{1F1F7}\u{1F1F4}', bg: '\u{1F1E7}\u{1F1EC}', el: '\u{1F1EC}\u{1F1F7}', hr: '\u{1F1ED}\u{1F1F7}', sl: '\u{1F1F8}\u{1F1EE}', et: '\u{1F1EA}\u{1F1EA}', lv: '\u{1F1F1}\u{1F1FB}', lt: '\u{1F1F1}\u{1F1F9}', mt: '\u{1F1F2}\u{1F1F9}', ga: '\u{1F1EE}\u{1F1EA}' };
const LANG_NAMES = { en: 'English', fr: 'Fran\u00e7ais', de: 'Deutsch', es: 'Espa\u00f1ol', it: 'Italiano', pt: 'Portugu\u00eas', nl: 'Nederlands', pl: 'Polski', sv: 'Svenska', da: 'Dansk', fi: 'Suomi', nb: 'Norsk', cs: '\u010ce\u0161tina', sk: 'Sloven\u010dina', hu: 'Magyar', ro: 'Rom\u00e2n\u0103', bg: '\u0411\u044a\u043b\u0433\u0430\u0440\u0441\u043a\u0438', el: '\u0395\u03bb\u03bb\u03b7\u03bd\u03b9\u03ba\u03ac', hr: 'Hrvatski', sl: 'Sloven\u0161\u010dina', et: 'Eesti', lv: 'Latvie\u0161u', lt: 'Lietuvi\u0173', mt: 'Malti', ga: 'Gaeilge' };

// --- E3-S1 (#15): bucket management on the Storage card ---
const I18N_C15 = {
  en: { create_bucket: 'Create bucket', bucket_name_ph: 'bucket name (a-z0-9-)', no_app_link: 'no app link', link_to_app: 'Link to app',
    buckets_quota_reached: 'Bucket quota reached ({0}/{1})', confirm_delete_bucket: 'Delete bucket {0}? Its data is destroyed.',
    bucket_created: 'Bucket created', bucket_deleted: 'Bucket deleted', link_saved: 'Link saved',
    force_link_confirm: 'This bucket is linked to a LIVE app — moving or unlinking it cuts that app\u2019s S3 access. Force?',
    no_buckets: 'No bucket yet.' },
  fr: { create_bucket: 'Cr\u00e9er un bucket', bucket_name_ph: 'nom du bucket (a-z0-9-)', no_app_link: 'aucun lien d\u2019app', link_to_app: 'Lier \u00e0 une app',
    buckets_quota_reached: 'Quota de buckets atteint ({0}/{1})', confirm_delete_bucket: 'Supprimer le bucket {0} ? Ses donn\u00e9es sont d\u00e9truites.',
    bucket_created: 'Bucket cr\u00e9\u00e9', bucket_deleted: 'Bucket supprim\u00e9', link_saved: 'Lien enregistr\u00e9',
    force_link_confirm: 'Ce bucket est li\u00e9 \u00e0 une app EN LIGNE — d\u00e9placer ou d\u00e9lier coupera son acc\u00e8s S3. Forcer ?',
    no_buckets: 'Aucun bucket pour le moment.' }
};
for (const [code, dict] of Object.entries(I18N_C15)) {
  if (I18N[code]) Object.assign(I18N[code], dict);
}

// --- E3-S2 (#15): session revocation (account page + admin per-user view) ---
const I18N_C16 = {
  en: { sessions_btn: 'Sessions', sess_created: 'created', sess_last_seen: 'last seen',
    revoke_all_sessions: 'Revoke all sessions', confirm_revoke_session: 'Revoke this session? That device will be logged out.',
    confirm_revoke_all_sessions: 'Revoke ALL sessions of {0}? Every device of this account will be logged out.',
    session_revoked: 'Session revoked', sessions_revoked: '{0} session(s) revoked' },
  fr: { sessions_btn: 'Sessions', sess_created: 'cr\u00e9\u00e9e le', sess_last_seen: 'vue le',
    revoke_all_sessions: 'R\u00e9voquer toutes les sessions', confirm_revoke_session: 'R\u00e9voquer cette session ? Cet appareil sera d\u00e9connect\u00e9.',
    confirm_revoke_all_sessions: 'R\u00e9voquer TOUTES les sessions de {0} ? Tous les appareils de ce compte seront d\u00e9connect\u00e9s.',
    session_revoked: 'Session r\u00e9voqu\u00e9e', sessions_revoked: '{0} session(s) r\u00e9voqu\u00e9e(s)' }
};
for (const [code, dict] of Object.entries(I18N_C16)) {
  if (I18N[code]) Object.assign(I18N[code], dict);
}

// --- E3-S3 (#68): role change from the panel (user card) ---
const I18N_C17 = {
  en: { role: 'Role', confirm_role_change: 'Change the role of {0} to {1}? They gain/lose admin privileges immediately.', role_saved: 'Role saved' },
  fr: { role: 'R\u00f4le', confirm_role_change: 'Changer le r\u00f4le de {0} en {1} ? Ils gagnent/perdent les droits admin imm\u00e9diatement.', role_saved: 'R\u00f4le enregistr\u00e9' }
};
for (const [code, dict] of Object.entries(I18N_C17)) {
  if (I18N[code]) Object.assign(I18N[code], dict);
}
const I18N_C18 = {
  en: { nav_audit: 'Audit', audit_title: 'Audit log', audit_hint: 'Parsed audit events, newest first. The server log stays the durable record.', audit_filter_all: 'All events', audit_prev: 'Prev', audit_next: 'Next', audit_empty: 'No audit events yet.', audit_count: '{0} events — page {1}' },
  fr: { nav_audit: 'Audit', audit_title: 'Journal d\u2019audit', audit_hint: '\u00c9v\u00e9nements d\u2019audit pars\u00e9s, plus r\u00e9cents d\u2019abord. Le journal serveur reste la trace durable.', audit_filter_all: 'Tous les \u00e9v\u00e9nements', audit_prev: 'Pr\u00e9c.', audit_next: 'Suiv.', audit_empty: 'Aucun \u00e9v\u00e9nement d\u2019audit pour le moment.', audit_count: '{0} \u00e9v\u00e9nements — page {1}' }
};
for (const [code, dict] of Object.entries(I18N_C18)) {
  if (I18N[code]) Object.assign(I18N[code], dict);
}

// --- E3-S5 (#68): storage & limits settings card (admin Settings page) ---
const I18N_C19 = {
  en: { storage_title: 'Storage & limits', storage_hint: 'Object-storage (garage) endpoint and quotas, editable here instead of config.yaml. Empty garage config path disables storage on the instance.',
    garage_config_label: 'garage.toml path on the default VPS (empty = storage disabled)', garage_bin_label: 'garage binary (absolute path)',
    max_buckets_label: 'Max buckets per user', bucket_quota_mb_label: 'Max bucket size (MB)',
    storage_enabled: 'storage enabled', storage_disabled: 'storage disabled' },
  fr: { storage_title: 'Stockage & limites', storage_hint: 'Point de terminaison de stockage objet (garage) et quotas, modifiables ici au lieu de config.yaml. Un chemin de garage vide d\u00e9sactive le stockage sur l\u2019instance.',
    garage_config_label: 'Chemin du garage.toml sur le VPS par d\u00e9faut (vide = stockage d\u00e9sactiv\u00e9)', garage_bin_label: 'Binaire garage (chemin absolu)',
    max_buckets_label: 'Nombre max de buckets par utilisateur', bucket_quota_mb_label: 'Taille max d\u2019un bucket (Mo)',
    storage_enabled: 'stockage activ\u00e9', storage_disabled: 'stockage d\u00e9sactiv\u00e9' }
};
for (const [code, dict] of Object.entries(I18N_C19)) {
  if (I18N[code]) Object.assign(I18N[code], dict);
}

// --- E3-S6 (#68): sites-tab create flow + app detail/files editor ---
const I18N_C20 = {
  en: { new_site_btn: 'New site', site_create_title: 'Create a site', site_create_hint: 'Static page (HTML) or app (project files with a Dockerfile at the root).',
    site_name_label: 'Site name (lowercase, digits, hyphens)', kind_label: 'Kind', site_html_label: 'HTML',
    app_files_label: 'Project files', app_files_hint: 'Path -> content. A Dockerfile at the root is required for apps.',
    add_file_btn: 'Add file', file_path_ph: 'path (e.g. Dockerfile)', file_content_ph: 'file content',
    icon_label: 'Icon (emoji, optional)', public_chk: 'Public', expose_mcp_chk: 'Expose MCP endpoint (/<site>/mcp)', expose_api_chk: 'Declare API (routes under /<site>/)',
    create_btn: 'Create', site_created_ok: 'Site created', site_name_invalid: 'Invalid name (lowercase, digits, hyphens)',
    app_files_edit: 'project files', files_saved_ok: 'Files saved and redeployed', detail_btn: 'Details',
    site_detail_title: 'App detail', replicas_label: 'Container', files_count_label: 'Files' },
  fr: { new_site_btn: 'Nouveau site', site_create_title: 'Cr\u00e9er un site', site_create_hint: 'Page statique (HTML) ou app (fichiers projet avec un Dockerfile \u00e0 la racine).',
    site_name_label: 'Nom du site (minuscules, chiffres, tirets)', kind_label: 'Type', site_html_label: 'HTML',
    app_files_label: 'Fichiers du projet', app_files_hint: 'Chemin -> contenu. Un Dockerfile \u00e0 la racine est requis pour les apps.',
    add_file_btn: 'Ajouter un fichier', file_path_ph: 'chemin (ex. Dockerfile)', file_content_ph: 'contenu du fichier',
    icon_label: 'Ic\u00f4ne (emoji, optionnel)', public_chk: 'Public', expose_mcp_chk: 'Exposer le endpoint MCP (/<site>/mcp)', expose_api_chk: 'D\u00e9clarer une API (routes sous /<site>/)',
    create_btn: 'Cr\u00e9er', site_created_ok: 'Site cr\u00e9\u00e9', site_name_invalid: 'Nom invalide (minuscules, chiffres, tirets)',
    app_files_edit: 'fichiers du projet', files_saved_ok: 'Fichiers enregistr\u00e9s et red\u00e9ploy\u00e9s', detail_btn: 'D\u00e9tails',
    site_detail_title: 'D\u00e9tail de l\u2019app', replicas_label: 'Conteneur', files_count_label: 'Fichiers' }
};
for (const [code, dict] of Object.entries(I18N_C20)) {
  if (I18N[code]) Object.assign(I18N[code], dict);
}

// --- E4 (#17): backups card (admin Settings page) ---
const I18N_C21 = {
  en: { backup_title: 'Backups', backup_hint: 'Nightly snapshot of the Garage bucket data beside the git mirror (bucket data never goes into git). Restore = git mirror + snapshot dir; the manifest storage section lists bucket names and sizes at snapshot time.',
    backup_enabled: 'backups enabled', backup_disabled: 'backups disabled',
    backup_summary: 'dir {0} \u00b7 retention {1} d \u00b7 prune oldest below {2} MB free \u00b7 nightly at {3}',
    backup_last_run: 'last run {0}: {1}', backup_ok: 'ok', backup_error: 'failed', backup_running: 'running\u2026',
    backup_never_ran: 'No snapshot run yet.', backup_no_snapshots: 'No snapshots yet.',
    backup_col_id: 'Snapshot', backup_col_date: 'Date', backup_col_size: 'Size',
    backup_snapshot_dir_label: 'Snapshot dir on the default VPS', backup_data_dir_label: 'Garage data dir on the default VPS',
    backup_retention_label: 'Retention window (days)', backup_min_free_label: 'Free-disk floor (MB) - oldest snapshots pruned below it',
    backup_hour_label: 'Nightly run hour (UTC, 0-23)', backup_enabled_chk: 'Enable nightly backups',
    backup_run_now: 'Run snapshot now', backup_run_ok: 'Snapshot completed' },
  fr: { backup_title: 'Sauvegardes', backup_hint: 'Snapshot nocturne des donn\u00e9es Garage \u00e0 c\u00f4t\u00e9 du miroir git (les donn\u00e9es ne vont jamais dans git). Restauration = miroir git + r\u00e9pertoire de snapshot ; la section storage du manifeste liste les buckets et tailles \u00e0 l\u2019instant du snapshot.',
    backup_enabled: 'sauvegardes actives', backup_disabled: 'sauvegardes d\u00e9sactiv\u00e9es',
    backup_summary: 'r\u00e9p. {0} \u00b7 r\u00e9tention {1} j \u00b7 purge du plus ancien sous {2} Mo libres \u00b7 nocturne \u00e0 {3}',
    backup_last_run: 'derni\u00e8re ex\u00e9cution {0} : {1}', backup_ok: 'ok', backup_error: '\u00e9chec', backup_running: 'en cours\u2026',
    backup_never_ran: 'Aucune ex\u00e9cution pour le moment.', backup_no_snapshots: 'Aucun snapshot pour le moment.',
    backup_col_id: 'Snapshot', backup_col_date: 'Date', backup_col_size: 'Taille',
    backup_snapshot_dir_label: 'R\u00e9pertoire des snapshots sur le VPS par d\u00e9faut', backup_data_dir_label: 'R\u00e9pertoire des donn\u00e9es Garage sur le VPS par d\u00e9faut',
    backup_retention_label: 'Fen\u00eatre de r\u00e9tention (jours)', backup_min_free_label: 'Plancher d\u2019espace libre (Mo) — plus ancien purg\u00e9 en dessous',
    backup_hour_label: 'Heure du run nocturne (UTC, 0-23)', backup_enabled_chk: 'Activer les sauvegardes nocturnes',
    backup_run_now: 'Lancer un snapshot', backup_run_ok: 'Snapshot termin\u00e9' }
};
for (const [code, dict] of Object.entries(I18N_C21)) {
  if (I18N[code]) Object.assign(I18N[code], dict);
}

// --- E5 (#28): secrets vault — profiles column + secrets panel page ---
const I18N_C22 = {
  en: { col_secrets: 'Secrets', prompt_profile_secrets: 'Max secrets for {0} (empty = unlimited):',
    pf_secrets_ph: '10', secrets_panel_link: 'Open the secrets vault',
    sec_title: 'Secrets vault', back_panel: 'Back to panel', vault_hint: 'Write-only: values are never displayed and never leave the platform except into your own app containers at /run/secrets/<NAME>. Generated secrets are created by the platform; filled secrets are typed by you below.',
    col_name: 'Name', col_kind: 'Kind', col_state: 'State', col_version: 'Version', col_grants: 'Grants', col_linkable: 'Agent-linkable', col_actions: 'Actions',
    badge_set: 'set', badge_unset: 'unset', create_title: 'Create a secret', ph_name: 'NAME (A-Z, 0-9, _)', opt_generated: 'generated (platform draws the value)', opt_filled: 'filled (you type the value)',
    ph_bytes: 'bytes', opt_hex: 'hex', opt_b64url: 'base64url', ph_prelink: 'pre-link app (filled only, optional)', btn_create: 'Create',
    fill_title: 'Fill secret', fill_hint: 'The value is sealed immediately (XChaCha20-Poly1305) and is never shown again. It is injected into the granted apps on their next (re)deploy.',
    ph_value: 'value (max 16 KiB)', btn_fill: 'Seal value', link_title: 'Link a secret to an app', ph_secret: 'SECRET NAME', ph_site: 'app site name', btn_link: 'Link', btn_unlink: 'Unlink',
    act_fill: 'fill', act_rotate: 'rotate', act_toggle: 'toggle', act_delete: 'delete', del_confirm: 'Delete {0}? Grants are revoked and the ciphertext destroyed.' },
  fr: { col_secrets: 'Secrets', prompt_profile_secrets: 'Nb max de secrets pour {0} (vide = illimit\u00e9) :',
    pf_secrets_ph: '10', secrets_panel_link: 'Ouvrir le coffre de secrets',
    sec_title: 'Coffre de secrets', back_panel: 'Retour au panel', vault_hint: 'Lecture interdite : les valeurs ne sont jamais affich\u00e9es et ne quittent la plateforme que vers vos conteneurs d\u2019apps \u00e0 /run/secrets/<NAME>. Les secrets g\u00e9n\u00e9r\u00e9s sont cr\u00e9\u00e9s par la plateforme ; les secrets remplis sont saisis par vous ci-dessous.',
    col_name: 'Nom', col_kind: 'Type', col_state: '\u00c9tat', col_version: 'Version', col_grants: 'Grants', col_linkable: 'Liable par agent', col_actions: 'Actions',
    badge_set: 'd\u00e9fini', badge_unset: 'vide', create_title: 'Cr\u00e9er un secret', ph_name: 'NOM (A-Z, 0-9, _)', opt_generated: 'g\u00e9n\u00e9r\u00e9 (la plateforme tire la valeur)', opt_filled: 'rempli (vous saisissez la valeur)',
    ph_bytes: 'octets', opt_hex: 'hex', opt_b64url: 'base64url', ph_prelink: 'pr\u00e9lier l\u2019app (rempli uniquement, optionnel)', btn_create: 'Cr\u00e9er',
    fill_title: 'Remplir le secret', fill_hint: 'La valeur est scell\u00e9e imm\u00e9diatement (XChaCha20-Poly1305) et ne sera plus jamais affich\u00e9e. Elle est inject\u00e9e dans les apps concern\u00e9es \u00e0 leur prochain (re)d\u00e9ploiement.',
    ph_value: 'valeur (max 16 Kio)', btn_fill: 'Sceller la valeur', link_title: 'Lier un secret \u00e0 une app', ph_secret: 'NOM DU SECRET', ph_site: 'nom du site app', btn_link: 'Lier', btn_unlink: 'D\u00e9lier',
    act_fill: 'remplir', act_rotate: 'rotater', act_toggle: 'basculer', act_delete: 'supprimer', del_confirm: 'Supprimer {0} ? Les grants sont r\u00e9voqu\u00e9s et le ciphertext d\u00e9truit.' }
};
for (const [code, dict] of Object.entries(I18N_C22)) {
  if (I18N[code]) Object.assign(I18N[code], dict);
}

// --- SEC-88 (#88): password or 2FA proof on human-only actions ---
const I18N_C23 = {
  en: { ph_proof: 'password or 2FA code', proof_title: 'Confirm it is you', btn_proof: 'Confirm', fill_apps: 'Apps that will receive the value:', fill_apps_none: 'none yet', proof_on_admin: 'Manage this on the admin site' },
  fr: { ph_proof: 'mot de passe ou code 2FA', proof_title: 'Confirmez que c\'est vous', btn_proof: 'Confirmer', fill_apps: 'Apps qui recevront la valeur :', fill_apps_none: 'aucune pour le moment', proof_on_admin: 'Gérer cela sur le site d\'administration' },
  de: { ph_proof: 'Passwort oder 2FA-Code', proof_title: 'Bestätigen Sie Ihre Identität', btn_proof: 'Bestätigen', fill_apps: 'Apps, die den Wert erhalten:', fill_apps_none: 'noch keine', proof_on_admin: 'Auf der Admin-Seite verwalten' },
  es: { ph_proof: 'contraseña o código 2FA', proof_title: 'Confirme que es usted', btn_proof: 'Confirmar', fill_apps: 'Apps que recibirán el valor:', fill_apps_none: 'ninguna por ahora', proof_on_admin: 'Gestionar en el sitio de administración' },
  it: { ph_proof: 'password o codice 2FA', proof_title: 'Conferma la tua identità', btn_proof: 'Conferma', fill_apps: 'App che riceveranno il valore:', fill_apps_none: 'nessuna per ora', proof_on_admin: 'Gestisci sul sito di amministrazione' },
  pt: { ph_proof: 'palavra-passe ou código 2FA', proof_title: 'Confirme a sua identidade', btn_proof: 'Confirmar', fill_apps: 'Apps que vão receber o valor:', fill_apps_none: 'nenhuma por agora', proof_on_admin: 'Gerir no site de administração' },
  nl: { ph_proof: 'wachtwoord of 2FA-code', proof_title: 'Bevestig dat u het bent', btn_proof: 'Bevestigen', fill_apps: 'Apps die de waarde ontvangen:', fill_apps_none: 'nog geen', proof_on_admin: 'Beheren op de beheersite' },
  pl: { ph_proof: 'hasło lub kod 2FA', proof_title: 'Potwierdź swoją tożsamość', btn_proof: 'Potwierdź', fill_apps: 'Aplikacje, które otrzymają wartość:', fill_apps_none: 'na razie brak', proof_on_admin: 'Zarządzaj na stronie administracyjnej' },
  sv: { ph_proof: 'lösenord eller 2FA-kod', proof_title: 'Bekräfta att det är du', btn_proof: 'Bekräfta', fill_apps: 'Appar som får värdet:', fill_apps_none: 'inga än', proof_on_admin: 'Hantera på adminsidan' },
  da: { ph_proof: 'adgangskode eller 2FA-kode', proof_title: 'Bekræft, at det er dig', btn_proof: 'Bekræft', fill_apps: 'Apps, der modtager værdien:', fill_apps_none: 'ingen endnu', proof_on_admin: 'Administrer på adminsiden' },
  fi: { ph_proof: 'salasana tai 2FA-koodi', proof_title: 'Vahvista henkilöllisyytesi', btn_proof: 'Vahvista', fill_apps: 'Sovellukset, jotka saavat arvon:', fill_apps_none: 'ei vielä yhtään', proof_on_admin: 'Hallitse ylläpitosivustolla' },
  nb: { ph_proof: 'passord eller 2FA-kode', proof_title: 'Bekreft at det er deg', btn_proof: 'Bekreft', fill_apps: 'Apper som får verdien:', fill_apps_none: 'ingen ennå', proof_on_admin: 'Administrer på adminsiden' },
  cs: { ph_proof: 'heslo nebo kód 2FA', proof_title: 'Potvrďte svou totožnost', btn_proof: 'Potvrdit', fill_apps: 'Aplikace, které hodnotu obdrží:', fill_apps_none: 'zatím žádné', proof_on_admin: 'Spravovat na administrátorském webu' },
  sk: { ph_proof: 'heslo alebo kód 2FA', proof_title: 'Potvrďte svoju totožnosť', btn_proof: 'Potvrdiť', fill_apps: 'Aplikácie, ktoré dostanú hodnotu:', fill_apps_none: 'zatiaľ žiadne', proof_on_admin: 'Spravovať na administrátorskom webe' },
  hu: { ph_proof: 'jelszó vagy 2FA-kód', proof_title: 'Erősítse meg személyazonosságát', btn_proof: 'Megerősítés', fill_apps: 'Az értéket megkapó alkalmazások:', fill_apps_none: 'még nincs', proof_on_admin: 'Kezelés az adminisztrációs oldalon' },
  ro: { ph_proof: 'parolă sau cod 2FA', proof_title: 'Confirmați-vă identitatea', btn_proof: 'Confirmă', fill_apps: 'Aplicații care vor primi valoarea:', fill_apps_none: 'niciuna deocamdată', proof_on_admin: 'Gestionați pe site-ul de administrare' },
  bg: { ph_proof: 'парола или 2FA код', proof_title: 'Потвърдете самоличността си', btn_proof: 'Потвърди', fill_apps: 'Приложения, които ще получат стойността:', fill_apps_none: 'засега няма', proof_on_admin: 'Управление в администраторския сайт' },
  el: { ph_proof: 'κωδικός πρόσβασης ή κωδικός 2FA', proof_title: 'Επιβεβαιώστε την ταυτότητά σας', btn_proof: 'Επιβεβαίωση', fill_apps: 'Εφαρμογές που θα λάβουν την τιμή:', fill_apps_none: 'καμία προς το παρόν', proof_on_admin: 'Διαχείριση στον ιστότοπο διαχείρισης' },
  hr: { ph_proof: 'lozinka ili 2FA kod', proof_title: 'Potvrdite svoj identitet', btn_proof: 'Potvrdi', fill_apps: 'Aplikacije koje će primiti vrijednost:', fill_apps_none: 'još nijedna', proof_on_admin: 'Upravljajte na administratorskoj stranici' },
  sl: { ph_proof: 'geslo ali koda 2FA', proof_title: 'Potrdite svojo identiteto', btn_proof: 'Potrdi', fill_apps: 'Aplikacije, ki bodo prejele vrednost:', fill_apps_none: 'še nobena', proof_on_admin: 'Upravljajte na skrbniškem mestu' },
  et: { ph_proof: 'parool või 2FA-kood', proof_title: 'Kinnitage oma isik', btn_proof: 'Kinnita', fill_apps: 'Rakendused, mis saavad väärtuse:', fill_apps_none: 'veel pole', proof_on_admin: 'Halda haldussaidil' },
  lv: { ph_proof: 'parole vai 2FA kods', proof_title: 'Apstipriniet savu identitāti', btn_proof: 'Apstiprināt', fill_apps: 'Lietotnes, kas saņems vērtību:', fill_apps_none: 'pagaidām nav', proof_on_admin: 'Pārvaldīt administrēšanas vietnē' },
  lt: { ph_proof: 'slaptažodis arba 2FA kodas', proof_title: 'Patvirtinkite savo tapatybę', btn_proof: 'Patvirtinti', fill_apps: 'Programos, kurios gaus reikšmę:', fill_apps_none: 'kol kas nėra', proof_on_admin: 'Tvarkyti administravimo svetainėje' },
  mt: { ph_proof: 'password jew kodiċi 2FA', proof_title: 'Ikkonferma li int', btn_proof: 'Ikkonferma', fill_apps: 'Apps li se jirċievu l-valur:', fill_apps_none: 'għadhom xejn', proof_on_admin: 'Immaniġġja fuq is-sit tal-amministrazzjoni' },
  ga: { ph_proof: 'pasfhocal nó cód 2FA', proof_title: 'Deimhnigh gur tusa atá ann', btn_proof: 'Deimhnigh', fill_apps: 'Aipeanna a gheobhaidh an luach:', fill_apps_none: 'ceann ar bith fós', proof_on_admin: 'Bainistigh ar an suíomh riaracháin' }
};
for (const [code, dict] of Object.entries(I18N_C23)) {
  if (I18N[code]) Object.assign(I18N[code], dict);
}
