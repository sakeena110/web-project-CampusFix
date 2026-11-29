# CampusFix — Campus Care, Connected

A responsive campus issue reporting and resolution portal built with HTML, CSS and vanilla JavaScript.

## Run
1. Extract the ZIP.
2. Keep `index.html`, `styles.css`, `app.js`, and `campus-photo.jpg` together in the same folder.
3. Open `index.html` in a modern browser.

## Features
- Student complaint submission with category, severity, campus location, description and optional image.
- Campus plan (5-floor main building + facilities) with clickable locations.
- Student complaint history and feedback.
- Admin dashboard with status and priority visualizations.
- Complaint management, filters, recurring-issue insights and analytics.
- LocalStorage persistence; demo data can be reset by the admin from the footer.
- Admin login: only a signed-in admin can open the dashboard, all complaints and analytics, change a status, delete a complaint or reset demo data.

The campus photograph supplied with the project is used as-is after cropping the phone screenshot borders so the complete visible building is shown. Google Fonts are optional; a system font fallback is provided.

## Admin login
- Click **Admin login** (top right). First-run account: username `admin`, password `CampusFix@2026`.
- Use **Change password** to set your own password. The dashboard shows a reminder until the default password is changed.
- **Multiple admins:** a signed-in admin opens **Manage admins** to add more admin accounts (username + password) or remove them. Each admin logs in with their own details. Nobody can create an admin account without being signed in as admin, you cannot remove yourself, and the last admin can never be removed. If an admin is removed while signed in, their session ends.
- Students need no login; they only see "Report issue" and "My complaints".
- Security measures: passwords are stored only as salted, repeatedly hashed SHA-256 values; session ends after 15 minutes of inactivity or when the tab closes; 5 wrong attempts lock sign-in for 60 seconds; admin actions (`updateStatus`, `deleteComplaint`, `addAdmin`, `removeAdmin`, reset) check the session themselves, so they cannot be run from the student view.
- Limitation to mention in the viva: everything runs in the browser, so someone with developer tools on the same computer could still tamper with LocalStorage. A real deployment would move authentication to a server (hashed passwords in a database, session cookie or JWT, role check on every API call). This project demonstrates the login flow and role-based access on the front end.

## Where the login code lives (app.js)
| Part | Function |
| --- | --- |
| Password hashing | `sha256()`, `hashPassword()` |
| Session | `getSession()`, `isAdmin()`, `writeSession()`, `endSession()` |
| Login + lockout | `attemptLogin()` |
| Change password | `changePassword()` |
| Add / remove admins | `addAdmin()`, `removeAdmin()`, `getAdmins()` |
| Role switch in the UI | `applySession()`, `logout()` |
