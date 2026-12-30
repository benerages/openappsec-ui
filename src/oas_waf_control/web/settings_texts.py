"""Every word of the settings, so that it can be translated in one place. What a field refuses is said by the module that
checks it: access.py, users.py and notify/."""

from __future__ import annotations

from markupsafe import Markup

TITLE = "Settings"
DEVICES = "Admin devices"
NOTIFICATIONS = "Notifications"
OUTAGES = "Find outages"
COUNTRIES = "Show countries"
USERS = "Users"
VERSION = "Version"
BACKUPS = "Backups"
AUDIT = "Audit log"
LEARNING = "Learning questions"
HIDDEN = "Hidden notices"

HELP = "Help"
ON, OFF = "On", "Off"
SAVE, CANCEL, REMOVE, ADD = "Save", "Cancel", "Remove", "Add"
SAVED, NOT_SAVED = "Saved", "Not saved"
NONE = "None"
NOT_KNOWN = "Not known"
CURRENT = "Your current password"
KEPT = "Kept. Enter another one to replace it"
CHANGED = "This was changed in the meantime. Look at it as it is now, and try again."

# --- the feet of the tiles; the first ones are amber
OPEN_TO_EVERYBODY = "Open to everybody"
CANNOT_SEND = "Nothing can be sent"
LAST_FAILED = "Last one failed"
LIFE_FAILED = "Sign of life failed"
NOBODY_TOLD = "Nobody is told"
COPY_FAILED = "Database copy failed"
THIS_INCLUDED = "This one included"
SET_BY_OPERATOR = "Set by the operator"
NOTHING_SENT = "Nothing sent yet"
EVERY_FIVE = "Every 5 minutes"
STAY_UNKNOWN = "Sites stay unknown"
NGINX_NOT_FOUND = "nginx is not found"
NGINX_SILENT = "nginx does not answer"
NO_FILE = "The file is missing"
FILE_UNREAD = "The file is not readable"
UP_TO_DATE = "Up to date"
NOT_LOOKED = "Does not look for new ones"
NOT_LOOKED_YET = "Not looked for new ones yet"
NO_COPY = "None yet"
UNDER_SITES = "On the page Sites"
SERVICE_MISSING = "Optional, not installed"

# --- admin devices
DEVICE = "Device or network"
NAME = "Name"
FOUR, SIX = "IPv4", "IPv6"
THIS_DEVICE = "This device"
YOUR_ADDRESS = "Your address"
WITHOUT_NAME = "Without a name"
GIVE_NAME = "Give it a name"
ADD_DEVICE = "Add device"
LINKED = "Linked access lists"
STORED = "Stored list"
REMOVED = "Removed"
NO_DEVICE = "No device yet. Add your own address first."
READ_ONLY = "The operator of this server has set these addresses. They cannot be changed here."
STORED_HELP = (
    "This list does not count as long as the operator has set another one. nginx access lists that follow the admin "
    "devices keep following the stored list, never the other one.",
)
DEVICES_HELP = (
    "Only these addresses and networks can open OAS WAF Control. A change that would lock you out is refused, and the "
    "device that you use now cannot be removed.",
    "The IPv4 and the IPv6 address of a device stand together, because it comes with the one or the other. Two "
    "addresses with the same name are one device. A field takes several addresses, with a comma between them.",
    Markup(
        "The first entries come from <code>OAS_CONTROL_ADMIN_ALLOW</code>. With "
        "<code>OAS_CONTROL_ADMIN_ALLOW_OVERRIDE</code> the operator can set the list; it is only readable here then."
    ),
)
LINKED_HELP = ("These nginx access lists hold the addresses of the admin devices and change with them.",)
BEHIND = "Not up to date yet:"
BEHIND_WHY = "nginx still uses the addresses from before. OAS WAF Control tries again every minute. If it fails, the reason is on"
BEHIND_LINK = "the page Access lists"
LOCKOUT = "This would lock you out: your address {ip} would no longer be allowed."
OWN_DEVICE = "This is the device that you use now. It cannot be removed, or you would lock yourself out."
NO_ADDRESS = "Enter an IPv4 or an IPv6 address."
NEEDS_NAME = "Give the device a name, so that its addresses stay together."
INVALID = "Invalid address or network: {network}"
TWICE = "{network} is already in the list."

# --- notifications
SEND_VIA = "Send via"
MINE = "My notifications"
ATTACK = "Attack wave"
LIFE = "Sign of life"
PEOPLE = "Users of the sign-in service"
NTFY, MAIL, WEBHOOKS, WEBHOOK = "ntfy", "Mail", "Webhooks", "Webhook"
NOT_SET_UP = "Not set up"
SERVER, PORT, ENCRYPTION, USER, PASSWORD, SENDER = "Server", "Port", "Encryption", "User", "Password", "Sender"
TOKEN, REMOVE_TOKEN, REMOVE_PASSWORD = "Access token, if it needs one", "Remove the token", "Remove the password"
ADDRESS = "Address"
MODES = {"starttls": "STARTTLS", "tls": "TLS from the start", "none": "No encryption"}
SEND_HELP = (
    "What sending needs, once for all users.",
    Markup(
        "The token, the password and addresses with a secret are never shown again. They are in the file "
        "<code>notify-secrets.json</code> beside the database and not in its daily copies: enter them again after you "
        "have restored a copy elsewhere. A token or password goes away with another server."
    ),
    "ntfy: the token is for all users, so it has to be allowed to write to the topic of each. The server may be in "
    "your own network.",
    Markup(
        "Webhooks: users may enter an address that gets their notifications as JSON. It may be a private one only if "
        "<code>OAS_CONTROL_NOTIFY_ALLOW</code> names its network, see the README."
    ),
)
LIFE_HELP = (
    "OAS WAF Control calls this address once a minute as long as it runs and requests are checked. A monitor for such "
    "calls says when they stop, also if this whole server is down.",
)
ATTACK_HELP = (
    "An attack wave is when a site gets, within 10 minutes, so many events and at least so many times the usual "
    "number, or events from so many senders. For fewer notifications, 50 events are a good value.",
)
ALL_SITES, OWN_VALUES = "All sites", "Own settings"
EVENTS, FACTOR, SENDERS = "Events", "Times the usual", "Or senders"
FOR_ONE_SITE = "For one site"
SEND_TO, ABOUT_WHAT, WHICH_SITES = "Send to", "Notify me about", "Sites"
QUIET, SUMMARY, HOW = "Quiet hours", "Summary", "Language and addresses"
NO_TARGET = "Nobody yet"
MINE_HELP = (
    "These are yours alone. Without a target, or without a tick, nothing is sent.",
    "Whoever knows your topic at ntfy can read it, so choose one that nobody guesses. The address of a webhook is not "
    "shown again.",
    "What is not about a site, such as the protection, comes in any case. What has no tick for the quiet hours waits "
    "until they are over.",
    "A mail always has the addresses of visitors. Nothing of what a visitor sent is ever in a notification.",
    "The topic and the mail address are in the database and so in its daily copies. The address of the webhook is not.",
)
ABOUT = {
    "gone": (
        "Protection down",
        "OAS WAF does not answer, requests are not checked, or new protection settings were refused",
    ),
    "attack": (ATTACK, "when it begins, when it grows a lot or goes on for a day, and when it is over"),
    "own": ("Known visitor blocked", "a trusted address, a signed-in user, or a regular visitor"),
    "site": (
        "App of a site offline",
        "its app, or nginx for the whole site, does not answer for five minutes; and when it answers again",
    ),
    "certificate": ("Certificate expires soon", "it was not renewed although its time is nearly over"),
    "version": ("New version of OAS WAF", ""),
    "summary": (SUMMARY, "as often as you choose below"),
}
ABOUT_HELP = tuple(f"{title}: {more}." for title, more in ABOUT.values() if more)
IN_QUIET = "In quiet hours"
TOPIC, MAIL_ADDRESS, WEBHOOK_ADDRESS = "Topic at ntfy", "Mail address", "Address of a webhook"
ONLY_THESE, NO_SITE = "Only these", "No site is known here yet."
FROM, TO, AT = "From", "To", "At"
SUMMARIES = {"off": "Off", "daily": "Every day", "weekly": "Every week"}
HOW_OFTEN, WEEKDAY = "How often", "Day of a weekly one"
DAYS = ("Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday")
LANGUAGE = "Language"
VISITORS = "Addresses of visitors also by ntfy and webhook"
PEOPLE_HELP = (
    "OAS WAF Control does not hear when somebody is removed there. Remove the notifications of those who are gone.",
)
NO_WAY_OUT = "Nothing can be sent now: every network of OAS WAF Control is internal."
NO_WAY_OUT_HELP = Markup(
    "The file <code>compose.notify.yaml</code> gives OAS WAF Control a network that leads outside, see “Notifications” "
    "in the README."
)
TEST_SENT = "The test notification is on its way. The line below says whether it went out."
TEST = "Test"
CHANNEL_NOT_SET_UP = f"Not set up under “{SEND_VIA}”."
CHANNEL_NO_TARGET = "No target yet."
ON_ITS_WAY = "A notification is on its way."
OTHER_ACCOUNT = "This page was opened for another account. Reload it and try again."
NO_CHANNEL = "There is no such channel."
CHANNEL_NOT_READY = "This channel has no target yet, or is not set up under “Send via”."
MANY_TESTS = "There were many test notifications in the last hour. Try again later."
TIMES = "Enter each time as hours and minutes, such as 07:30."
NO_SITES_CHOSEN = "Choose at least one site, or all sites."
NTFY_TOPIC = "Enter the address of the ntfy server without a topic. Each user has a topic of their own."
BAD_TOKEN = "The token has characters that cannot be in one."
CHOOSE_ENCRYPTION = "Choose how the connection to the mail server is encrypted."
NEEDS_SENDER = "Mail needs the address that it comes from."
NEEDS_ENCRYPTION = "A password is not sent without encryption. Choose STARTTLS or TLS, or remove the password."
TOO_MANY_RULES = "There are too many sites with settings of their own."

# --- find outages
ASK = "Ask sites without visitors"
ASKED_AT, ASKED_FROM = "nginx is asked at", "The questions come from"
OUTAGES_HELP = (
    "If nobody has visited a site for 15 minutes, OAS WAF Control asks it every 5 minutes whether its app answers. It "
    "asks your own nginx, never another address, and these questions count neither as visits nor as events.",
    "An access list that refuses the address of the questions leaves the state of its site unknown. Without the "
    "questions, the state is not known if nobody has visited a site for an hour.",
    Markup("<code>OAS_CONTROL_NGINX_ADDRESS</code> says where nginx is if it is not found."),
)

# --- show countries
DATABASE, BUILT, FILE = "Database", "As of", "File"
COUNTRIES_HELP = (
    "The country of an address is shown beside it. It is looked up on this server; no address is sent elsewhere.",
    Markup(
        "Set <code>OAS_CONTROL_GEOIP_DB</code> to a MaxMind DB file to show the countries. The README says where to "
        "get one."
    ),
)
OLD_FILE_STAYS = "The file read before stays in use."

# --- users
MY_ACCOUNT = "My account"
SIGNED_IN_AS = "Signed in as"
USER_NAME = "User name"
NEW_PASSWORD, REPEAT = "New password", "Repeat new password"
FIRST_PASSWORD, REPEAT_FIRST = "Password", "Repeat password"
YOU = "You"
ADD_USER = "Add user"
USER_ADDED, USER_REMOVED = "User added", "User removed"
USERS_HELP = (
    "Every change here asks for your current password. A password needs at least 12 characters, at least one of them "
    "neither a letter nor a digit.",
    "A new password ends your other sessions; this one stays signed in. Every user can do everything.",
)
SSO_HERE = "Your password and your name are managed there."
SSO_HELP = (
    Markup(
        "<code>OAS_CONTROL_OIDC_USERS</code> and <code>OAS_CONTROL_OIDC_GROUPS</code> decide who may use this "
        "interface; a change of them ends every session from there."
    ),
)
SSO_OTHER_USERS = "To change the users kept here, sign in with the password of one of them."
SSO_NO_PASSWORDS = "The users kept here cannot sign in now."
SSO_NO_PASSWORDS_HELP = (Markup("<code>OAS_CONTROL_PASSWORD_LOGIN</code> is off."),)
EXTERNAL = "The users are managed in a file of the operator. Change them there."
EXTERNAL_HELP = (Markup("The file is the one that <code>OAS_CONTROL_AUTH_FILE</code> names."),)
UNSYNCED = (
    "The change is in effect, but the storage did not confirm it is on disk, so it may not survive a crash of the "
    "host. Check the users after such a crash."
)
WRONG_CURRENT = "Current password is wrong."
MISMATCH = "The new passwords do not match."
SELF = "You cannot remove yourself."
SIGN_IN_AGAIN = "Your account changed meanwhile. Sign in again."
SSO = "You are signed in through the provider. Sign in with a password of this UI to change its users."

# --- version
IS_AVAILABLE = "is available"
SEE, SITES_PAGE = "see", "Sites"
RUNNING, NEWEST, LOOKED = "OAS WAF", "Newest version", "Last looked"
IS_NEWEST = "This is the newest version."
VERSION_HELP = (
    "OAS WAF Control asks GitHub twice a day for the releases and sends nothing about this server. The README describes "
    "the update.",
    Markup("<code>OAS_CONTROL_UPDATE_CHECK=0</code> switches the question off."),
)
COFFEE = "OAS WAF is free. If it helps you, you can"
COFFEE_LINK = "buy me a coffee"

# --- backups
BACKUPS_HELP = (
    "This list shows each change of the protection settings. Restore puts them back to how they were before that change; "
    "the later ones are undone too.",
    "The database of OAS WAF Control is copied once a day by itself, see the README.",
)
RESTORE = "Restore"
CHANGED_AT, WHAT_CHANGED = "When", "What was changed"
NO_COPIES = "Nothing was changed yet."
NO_CHANGE = "nothing"
ALREADY_SO = "The protection settings are already like this. Nothing was changed."
CHANGES_SHOWN = 3  # of one change at several places; the others are behind a click

# --- audit log
AUDIT_HELP = (
    "Every change made on these pages, and every sign-in, with the user and the address it came from. What was only "
    "looked at is not here, nor what was changed by hand in a file.",
    "Nobody can change or delete lines here. They are also in the output of the container.",
)
WHO, FROM_ADDRESS, WHAT, RESULT = "User", "Address", "What", "Result"
RESULTS = {"done": "done", "refused": "refused", "failed": "failed"}
NO_AUDIT = "Nothing was changed yet."
IN_24_HOURS = "in 24 hours"

# --- learning questions
LEARNING_ON = "The questions are on the page"
LEARNING_OFF = (
    "The learning service is not installed. OAS WAF learns without it too: each site by itself, by the same rules. "
    "The service adds three things:"
)
LEARNING_ADDS = (
    ("Questions", "It asks you about what it is not sure of. Your answer guides what is learned."),
    ("Progress", "It shows for each site how far the learning is, and what to do next."),
    ("Learning together", "Several OAS WAF in front of the same sites share what they learn."),
)
LEARNING_COSTS = "It needs two more containers, one of them a database, with up to 1.3 GB of memory together."
LEARNING_HELP = (
    "OAS WAF learns what is ordinary for each site by itself. With the extra service it also asks about what it is not "
    "sure of.",
    Markup("<code>compose.learning.yaml</code> adds the service, see the README."),
)

# --- hidden notices
HIDDEN_HELP = (
    "You have hidden these notices. Each comes back at the time beside it, or earlier if it has a new reason. They are "
    "hidden for you only.",
)
SHOW_AGAIN = "Show again"


def count(n: int, one: str, many: str = "") -> str:
    return one if n == 1 else many or f"{one}s"


def devices(n: int) -> str:
    return count(n, "device")


def addresses(n: int) -> str:
    return count(n, "address", "addresses")


def ways(n: int) -> str:
    return count(n, "way")


def sites(n: int) -> str:
    return f"{n} {count(n, 'site')}"


def last(at: str) -> str:
    return f"Last {at}"


def as_of(day: str) -> str:
    return f"As of {day}"


def available(version: str) -> str:
    return f"{version} {IS_AVAILABLE}"


def signed_in(user: str) -> str:
    return f"Signed in: {user}"


def from_events(n: int) -> str:
    return f"From {n:,} {count(n, 'event')}"


def rule(events: int, factor: int, senders: int) -> str:
    return f"{events:,} events, {factor} times the usual, or {senders:,} senders"


def of_all(n: int, total: int) -> str:
    return f"{n} of {total}"


def span(start: str, end: str) -> str:
    return f"{start} to {end}"


def saved_at(clock: str) -> str:
    return f"{SAVED} {clock}"


def done_at(what: str, clock: str) -> str:
    return f"{what} {clock}"


def remove_device(name: str) -> str:
    return f"Remove {name}? It can no longer open OAS WAF Control."


def remove_life(host: str) -> str:
    return f"Remove the address at {host}"


def remove_webhook(host: str) -> str:
    return f"Remove the webhook at {host}"


def restored(at: str, hint: str) -> str:
    return (
        f"The change of {at} and every later one were undone. This can be undone too, see the top of the list. {hint}"
    )


def restore(at: str) -> str:
    return f"Undo the change of {at}, and every change after it?"


def audit_kept(days: int) -> str:
    return f"Kept for {days} days."


def audit_more(n: int) -> str:
    return f"{n:,} older lines are not shown. Search or filter to find them."


def audit_cut(n: int) -> str:
    return f"These are the newest {n:,} lines. The search looks only at them."


def more_changes(n: int) -> str:
    return f"{n} more"


def newest_kept(n: int) -> str:
    return f"The last {n} changes are kept."


def failed(at: str, why: str) -> str:
    return f"The last one did not go out ({at}). {why}"


def works(at: str) -> str:
    return f"Works. The last one went out {at}."


def waiting(n: int, at: str) -> str:
    return f"{n} waiting, next try {at}."


def given_up(n: int) -> str:
    return f"{n} given up."


def unknown(n: int) -> str:
    return f"{n} may not have arrived, because OAS WAF Control stopped while sending."


def could_not_look(why: str) -> str:
    return f"Could not look for a newer version: {why}."


def copy_failed(why: str) -> str:
    return f"The last daily copy of the database failed: {why}. OAS WAF Control tries again every hour."


def policy_unread(why: object) -> str:
    return f"The file with the protection settings could not be read: {why}"


def through(provider: str) -> str:
    return f"through {provider}."


def hidden_until(at: str, small: bool) -> str:
    return f"{'small' if small else 'hidden'} until {at}"


def summary_gap(missing_channel: bool) -> str:
    missing = "tick a channel in its row" if missing_channel else "choose every day or every week"
    return f"No summary will come: {missing}."
