# Requirements Document

## Introduction

Replace the existing HTTP Basic Authentication in the Invariant Enforcement web application with a session-based, multi-user authentication system. The system introduces a modern login page (based on the new-design templates), role-based access control (read-only and full admin, expandable later), user management within the central settings area, mandatory password change on first login, and comprehensive user activity logging. The default base template is replaced with the new-design base template, and the default credential set remains admin/admin.

## Glossary

- **Auth_System**: The server-side authentication module responsible for session management, credential verification, password hashing, and login/logout flows.
- **Login_Page**: The client-facing login form rendered from the new-design/login.html template with animated authentication feedback.
- **User_Store**: The persistent JSON or SQLite-backed storage holding user records (username, password hash, role, metadata).
- **User_Management_Page**: The admin-only UI tab within central settings for creating, editing, and deleting user accounts.
- **Activity_Logger**: The subsystem that records all user-initiated actions (login, logout, password change, settings change, user CRUD) into the existing activity log infrastructure.
- **Role**: A permission level assigned to each user. Initially "admin" (full access) and "read_only" (view-only access).
- **Session**: A server-side Flask session tied to a browser cookie that tracks the authenticated user and their role.
- **Password_Policy**: The set of rules governing password strength, currently requiring a minimum of 10 characters.
- **Base_Template**: The root HTML template (base.html) from which all other pages inherit layout, navbar, and footer.
- **Central_Navigation**: The top-level navbar in base_central.html containing tabs for Firewalls, Task Queue, Activity Log, Settings, and Guide.

## Requirements

### Requirement 1: Session-Based Authentication

**User Story:** As a system administrator, I want session-based authentication to replace HTTP Basic Auth, so that users have a secure, modern login experience with proper session management.

#### Acceptance Criteria

1. WHEN a user navigates to any protected route without an active Session, THE Auth_System SHALL redirect the user to the Login_Page.
2. WHEN a user submits valid credentials on the Login_Page, THE Auth_System SHALL create a server-side Session and redirect the user to the dashboard.
3. WHEN a user submits invalid credentials on the Login_Page, THE Auth_System SHALL return an error message without revealing whether the username or password was incorrect.
4. WHEN a user clicks the logout link, THE Auth_System SHALL destroy the active Session and redirect the user to the Login_Page.
5. THE Auth_System SHALL use cryptographically secure, randomly generated secret keys for session signing.
6. THE Auth_System SHALL set session cookies with HttpOnly, Secure (when HTTPS), and SameSite=Lax attributes.
7. WHEN the application starts for the first time with no existing User_Store, THE Auth_System SHALL create a default admin user with username "admin" and password "admin".

### Requirement 2: Modern Login Page

**User Story:** As a user, I want a visually polished login page, so that the application feels professional and trustworthy.

#### Acceptance Criteria

1. THE Login_Page SHALL render using the design from new-design/login.html with the animated authentication flow (spinner, border scan, success/error states).
2. THE Login_Page SHALL display the application logo from the logo.svg asset located in the new-design directory.
3. THE Login_Page SHALL display the brand title "Cyber Membrane Suite" and subtitle as defined in the new-design/login.html template.
4. WHEN authentication fails, THE Login_Page SHALL display a shake animation on the login card and show a generic error message.
5. WHEN authentication succeeds, THE Login_Page SHALL play the success animation sequence (green border, card exit) before redirecting to the dashboard.
6. THE Login_Page SHALL be accessible without authentication (public route).

### Requirement 3: Base Template Replacement

**User Story:** As a developer, I want the default base template replaced with the new-design base template, so that all pages share the updated modern look and feel.

#### Acceptance Criteria

1. THE Base_Template SHALL be overwritten with the content and styling from new-design/base.html, including the dark/light theme toggle, updated navbar, and footer design.
2. THE Base_Template SHALL serve the logo.svg and logo.png files from the new-design directory as static assets accessible at /assets/logo.svg and /assets/logo.png.
3. THE Base_Template SHALL include a logout link in the navbar that triggers session destruction.
4. THE Base_Template SHALL display the currently logged-in username in the navbar.
5. THE Base_Template SHALL preserve all existing Jinja2 blocks (title, extra_head, navbar, content, extra_scripts) for backward compatibility with existing page templates.

### Requirement 4: Password Policy Enforcement

**User Story:** As a security administrator, I want strong password requirements enforced, so that user accounts are resistant to brute-force attacks.

#### Acceptance Criteria

1. WHEN a user or administrator sets or changes a password, THE Auth_System SHALL reject passwords shorter than 10 characters and return a descriptive error.
2. THE Auth_System SHALL hash all passwords using Werkzeug's generate_password_hash with a secure algorithm (pbkdf2:sha256 or better).
3. THE Auth_System SHALL never store or transmit passwords in plaintext.

### Requirement 5: First-Time Password Change

**User Story:** As a new user logging in with default credentials, I want to be prompted to change my password immediately, so that the system is secured from the first use.

#### Acceptance Criteria

1. WHEN a user logs in and the user account is flagged as requiring a password change, THE Auth_System SHALL set a session flag "must_change_password" to true.
2. WHILE the Session has "must_change_password" set to true, THE Base_Template SHALL display a modal dialog prompting the user to set a new password before any other banner or modal.
3. WHEN the user submits a valid new password through the change-password modal, THE Auth_System SHALL update the password hash in the User_Store, clear the "must_change_password" flag, and reload the page.
4. THE Auth_System SHALL display the password change modal BEFORE the welcome feature banner on first login, ensuring the user secures the account before seeing the welcome content.
5. WHEN the default admin account is created with password "admin", THE Auth_System SHALL flag the account as requiring a password change on first login.

### Requirement 6: Role-Based Access Control

**User Story:** As an administrator, I want to assign roles to users, so that I can control who can view versus who can modify system configuration.

#### Acceptance Criteria

1. THE Auth_System SHALL support two initial roles: "admin" (full read-write access) and "read_only" (view-only access).
2. WHILE a user with the "read_only" role is logged in, THE Auth_System SHALL prevent that user from executing any state-changing API endpoints (POST, PUT, DELETE) and return a 403 Forbidden response.
3. WHILE a user with the "read_only" role is logged in, THE Base_Template SHALL hide or disable action buttons (add, edit, delete, enforce, scan) in the UI.
4. THE Auth_System SHALL store the role as part of each user record in the User_Store.
5. WHEN a new role is needed in the future, THE Auth_System SHALL support adding roles without requiring schema changes to the User_Store (extensible role field).

### Requirement 7: User Management Page

**User Story:** As an administrator, I want a user management interface in the central settings area, so that I can create, edit, and remove user accounts from the dashboard.

#### Acceptance Criteria

1. THE User_Management_Page SHALL appear as a tab labeled "Users" in the Central_Navigation alongside the existing Activity Log, Task Queue, and Settings tabs.
2. THE User_Management_Page SHALL display a table listing all users with columns: username, role, created date, and last login date.
3. WHEN an admin clicks "Add User", THE User_Management_Page SHALL display a form to enter a username, password (minimum 10 characters), and role selection (admin or read_only).
4. WHEN an admin submits the add-user form with valid data, THE Auth_System SHALL create the new user in the User_Store with the "must_change_password" flag set to true.
5. WHEN an admin clicks "Delete" on a user row, THE User_Management_Page SHALL prompt for confirmation and then remove the user from the User_Store.
6. THE User_Management_Page SHALL prevent deletion of the last remaining admin user to avoid lockout.
7. WHILE a user with the "read_only" role is logged in, THE User_Management_Page SHALL be inaccessible and return a 403 Forbidden response.
8. WHEN an admin edits a user, THE User_Management_Page SHALL allow changing the role and optionally resetting the password.

### Requirement 8: User Activity Logging

**User Story:** As a security auditor, I want all user actions logged, so that I can trace who did what and when.

#### Acceptance Criteria

1. WHEN a user logs in successfully, THE Activity_Logger SHALL record the event with the username, timestamp, source IP address, and event type "user_login".
2. WHEN a user fails to log in, THE Activity_Logger SHALL record the event with the attempted username, timestamp, source IP address, and event type "user_login_failed".
3. WHEN a user logs out, THE Activity_Logger SHALL record the event with the username, timestamp, and event type "user_logout".
4. WHEN a user changes a password, THE Activity_Logger SHALL record the event with the username, timestamp, and event type "user_password_change".
5. WHEN an admin creates, edits, or deletes a user account, THE Activity_Logger SHALL record the event with the admin username, target username, timestamp, and event type "user_management".
6. WHEN a user performs any state-changing action (enforcement, scan, baseline capture, settings update), THE Activity_Logger SHALL record the event with the username and action details.
7. THE Activity_Logger SHALL integrate with the existing activity log infrastructure so that user events appear in the central Activity Log page.

### Requirement 9: Secure Credential Storage

**User Story:** As a security-conscious operator, I want user credentials stored securely on disk, so that a file system compromise does not immediately expose passwords.

#### Acceptance Criteria

1. THE User_Store SHALL store password hashes using Werkzeug's generate_password_hash (pbkdf2:sha256 or better), never plaintext passwords.
2. THE User_Store file SHALL have file permissions set to 0o600 (owner read-write only).
3. WHEN the User_Store is read from disk, THE Auth_System SHALL validate the data structure and handle corrupted files gracefully by falling back to the default admin account.
4. THE User_Store SHALL store each user record with fields: username, password_hash, role, must_change_password, created_at, and last_login.

### Requirement 10: Migration from Basic Auth

**User Story:** As an existing user, I want a seamless transition from basic auth to the new login system, so that I do not lose access or need manual reconfiguration.

#### Acceptance Criteria

1. WHEN the application starts and detects an existing web_credentials.json file (from the old basic auth system), THE Auth_System SHALL migrate the stored username and password hash into the new User_Store as an admin user.
2. WHEN migration is complete, THE Auth_System SHALL mark the migrated account with "must_change_password" set to false (preserving existing credentials).
3. IF the existing web_credentials.json file is corrupted or unreadable, THEN THE Auth_System SHALL fall back to creating the default admin/admin account with "must_change_password" set to true.
4. THE Auth_System SHALL remove all HTTP Basic Auth decorators and middleware from existing route blueprints after migration.
