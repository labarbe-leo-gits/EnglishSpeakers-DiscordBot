import io
import os
import asyncio
import secrets
import traceback
from datetime import datetime, timedelta, timezone
from typing import Optional
from contextlib import asynccontextmanager

import discord
import httpx
from discord import app_commands
from discord.ext import commands
from fastapi import FastAPI, HTTPException, Depends, Header
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import uvicorn
from dotenv import load_dotenv
from playwright.async_api import async_playwright

try:
    from zoneinfo import ZoneInfo
    PARIS = ZoneInfo("Europe/Paris")
except Exception:  # tzdata missing on the host: fall back to a fixed UTC+1 offset
    PARIS = timezone(timedelta(hours=1))

load_dotenv()
TOKEN = os.getenv("DISCORD_TOKEN")
API_KEY = os.getenv("API_KEY")
API_URL = os.getenv("API_URL")
EMAIL = os.getenv("EMAIL")
PASSWORD = os.getenv("PASSWORD")
GUILD_ID = os.getenv("GUILD_ID")

STUDENT_LOGIN_URL = "http://hainu.fr/englishspeakers/student/login.php"
ADMIN_LOGIN_URL = "http://hainu.fr/englishspeakers/public/login.php"
DOWNLOAD_URL = "https://hainu.fr/englishspeakers/public/download.php"
LEADERBOARD_URL = "https://hainu.fr/englishspeakers/public/points.php"
PRIVACY_URL = "https://hainu.fr/englishspeakers/legal/privacy.php"
TOS_URL = "https://hainu.fr/englishspeakers/legal/tos.php"

HISTORY_PAGE_SIZE = 8
ATTENDANCE_PAGE_SIZE = 8
LEADERBOARD_PAGE_SIZE = 10
EVENTS_PAGE_SIZE = 5

intents = discord.Intents.default()
intents.message_content = True
intents.members = True

bot = commands.Bot(command_prefix="!", intents=intents)
bot.remove_command("help")

# ---------- FastAPI Lifespan ----------

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Starts the Discord bot in the background when Uvicorn starts FastAPI."""
    if not TOKEN:
        print("[CRITICAL] DISCORD_TOKEN is missing from environment variables!")
    else:
        # Run bot.start in an asynchronous background task on the same event loop
        asyncio.create_task(bot.start(TOKEN))
        print("[INFO] Discord bot background task started.")
    yield
    # Cleanup on application shutdown
    if not bot.is_closed():
        await bot.close()
        print("[INFO] Discord bot shut down gracefully.")

app = FastAPI(lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ---------- Health Check Route ----------

@app.get("/")
async def root_health_check():
    """Satisfies Render's health check monitor to avoid 404 errors."""
    return {
        "status": "online",
        "bot_ready": bot.is_ready(),
        "bot_user": str(bot.user) if bot.user else None
    }

# ---------- Dependencies ----------

async def require_api_key(x_api_key: Optional[str] = Header(default=None)):
    if API_KEY:
        if not x_api_key or not secrets.compare_digest(x_api_key, API_KEY):
            raise HTTPException(status_code=401, detail="Invalid or missing API key.")

async def require_bot_ready():
    if not bot.is_ready():
        raise HTTPException(status_code=503, detail="Bot is not connected to Discord yet.")

# ---------- Payloads ----------

class DMPayload(BaseModel):
    target: str
    message: str

class ChannelPayload(BaseModel):
    channel_id: str
    message: str

# ---------- API helpers ----------

async def resolve_user(target: str):
    user = None
    if target.isdigit():
        try:
            user = await bot.fetch_user(int(target))
        except discord.NotFound:
            pass

    if not user:
        for guild in bot.guilds:
            member = guild.get_member_named(target)
            if member:
                user = member
                break

    if not user:
        raise HTTPException(
            status_code=404,
            detail=f"User '{target}' not found.",
        )
    return user

def insert_api_key_into_headers(headers: dict) -> dict:
    if API_KEY:
        headers["X-API-Key"] = API_KEY
    return headers

async def api_login():
    if not EMAIL or not PASSWORD:
        raise HTTPException(status_code=500, detail="API credentials are not set.")

    headers = insert_api_key_into_headers({})
    async with httpx.AsyncClient(follow_redirects=True, timeout=10) as client:
        response = await client.post(
            API_URL,
            params={"resource": "login"},
            json={"email": EMAIL, "password": PASSWORD},
            headers=headers,
        )

    if response.status_code != 200:
        raise HTTPException(status_code=500, detail="Failed to log into the API.")

    token = response.json().get("token")
    if not token:
        raise HTTPException(status_code=500, detail="API login did not return a token.")
    return token

_token: Optional[str] = None

async def api_validate_credentials(payload: dict) -> dict:
    """POSTs a login payload to the API and returns the JSON response
    ({"token": ..., "user_type": ..., "user": {...}}) if the credentials are valid."""
    headers = insert_api_key_into_headers({})
    async with httpx.AsyncClient(follow_redirects=True, timeout=10) as client:
        response = await client.post(
            API_URL,
            params={"resource": "login"},
            json=payload,
            headers=headers,
        )

    if response.status_code == 401:
        raise HTTPException(status_code=401, detail="Invalid credentials.")
    if response.status_code != 200:
        raise HTTPException(status_code=500, detail="API login error.")

    data = response.json()
    if not data.get("token"):
        raise HTTPException(status_code=401, detail="Invalid credentials.")

    return data

async def login_speaker_student_portal(unique_name: str, password: str) -> bool:
    if not unique_name or not password:
        raise HTTPException(status_code=400, detail="Credentials required.")

    await api_validate_credentials({"unique_name": unique_name, "password": password})
    return True

async def login_admin_portal(email: str, password: str) -> dict:
    """Secondary login used by the admin /pdf form (email + password)."""
    if not email or not password:
        raise HTTPException(status_code=400, detail="Credentials required.")

    # Same request as the standard (unique_name) login, but with the email instead.
    # user_type="admin" restricts it to ADMINS accounts.
    return await api_validate_credentials(
        {"email": email, "password": password, "user_type": "admin"}
    )

async def get_token(force_refresh: bool = False) -> str:
    global _token
    if force_refresh or not _token:
        _token = await api_login()
    return _token

async def auth_headers(force_refresh: bool = False) -> dict:
    headers = insert_api_key_into_headers({})
    headers["Authorization"] = f"Bearer {await get_token(force_refresh)}"
    return headers

async def api_request(method: str, params: Optional[dict] = None, json_body: Optional[dict] = None) -> dict:
    """Generic authenticated API call (token refresh on 401).
    Returns the decoded JSON. On any HTTP error raises HTTPException whose
    `detail` is the API's own message when it provided one."""
    response = None
    async with httpx.AsyncClient(follow_redirects=True, timeout=10) as client:
        for attempt in range(2):
            headers = await auth_headers(force_refresh=(attempt == 1))
            response = await client.request(
                method, API_URL, params=params, json=json_body, headers=headers
            )
            if response.status_code != 401:
                break

    try:
        data = response.json()
    except ValueError:
        data = {}

    if response.status_code >= 400:
        message = data.get("message") if isinstance(data, dict) else None
        raise HTTPException(
            status_code=response.status_code,
            detail=message or f"API error ({response.status_code}).",
        )
    return data if isinstance(data, dict) else {}

async def fetch_speakers() -> list:
    response = None
    async with httpx.AsyncClient(follow_redirects=True, timeout=10) as client:
        for attempt in range(2):
            headers = await auth_headers(force_refresh=(attempt == 1))
            response = await client.get(
                API_URL, params={"resource": "speakers"}, headers=headers
            )
            if response.status_code != 401:
                break

    if response.status_code != 200:
        raise HTTPException(status_code=500, detail="Failed to fetch speakers.")

    return response.json().get("speakers", [])

async def fetch_variable(client: httpx.AsyncClient, name: str):
    """Returns the value of a variable from the API's variables route.
    The API answers {"success": true, "variable": {"variable_name": ..., "variable_value": ...}}."""
    response = None
    for attempt in range(2):
        headers = await auth_headers(force_refresh=(attempt == 1))
        response = await client.get(
            API_URL,
            params={"resource": "variables", "name": name},
            headers=headers,
        )
        if response.status_code != 401:
            break
    response.raise_for_status()
    variable = response.json().get("variable") or {}
    return variable.get("variable_value")

async def get_max_points():
    """Returns the max_points variable as a number, or None if unavailable."""
    try:
        async with httpx.AsyncClient(follow_redirects=True, timeout=10.0) as client:
            return to_number(await fetch_variable(client, "max_points"), None)
    except Exception as e:
        print(f"[max_points] lookup failed: {e}")
        return None

async def fetch_admin_attendance(admin_id: str) -> list:
    """Fetches the attendance records for an admin account by ID.
    Always returns a list, whatever shape the API answers with."""
    response = None
    async with httpx.AsyncClient(follow_redirects=True, timeout=10) as client:
        for attempt in range(2):
            headers = await auth_headers(force_refresh=(attempt == 1))
            response = await client.get(
                API_URL,
                params={"resource": "admins", "id": admin_id, "action": "attendance"},
                headers=headers,
            )
            if response.status_code != 401:
                break

    if response.status_code != 200:
        raise HTTPException(status_code=500, detail="Failed to fetch admin attendance.")

    data = response.json()

    # Possible shapes:
    #   {"attendance": [...]}
    #   {"admin": [...]}
    #   {"admin": {..., "attendance": [...]}}
    if isinstance(data.get("attendance"), list):
        return data["attendance"]

    admin = data.get("admin")
    if isinstance(admin, list):
        return admin
    if isinstance(admin, dict):
        records = admin.get("attendance")
        return records if isinstance(records, list) else []

    return []

def to_number(value, default):
    """The API returns numbers as strings (e.g. "10.50"). Returns an int when the
    value is whole (9.0 -> 9), otherwise a float, or `default` if it isn't a number."""
    try:
        number = float(value)
    except (TypeError, ValueError):
        return default
    return int(number) if number == int(number) else number

def find_speaker_by_discord(speakers: list, author) -> Optional[dict]:
    """Returns the speaker whose linked discord_username matches the Discord user."""
    user_name = author.name.lower()
    full_user = str(author).lower()
    for speaker in speakers:
        api_username = (speaker.get("discord_username") or "").lower()
        if api_username and api_username in (user_name, full_user):
            return speaker
    return None

async def change_speaker_password(old_password: str, new_password: str, speaker_id: str) -> bool:
    """Changes a speaker's password via the API. Returns True if successful."""
    if not old_password or not new_password or not speaker_id:
        raise HTTPException(status_code=400, detail="Missing required parameters.")

    # Get the speaker's unique_name from the API
    async with httpx.AsyncClient(follow_redirects=True, timeout=10) as client:
        headers = await auth_headers()
        response = await client.get(
            API_URL,
            params={"resource": "speakers", "id": speaker_id},
            headers=headers,
        )
        if response.status_code != 200:
            raise HTTPException(status_code=500, detail="Failed to fetch speaker data.")
        speaker_data = response.json().get("speaker")
        if not speaker_data:
            raise HTTPException(status_code=404, detail="Speaker not found.")
        unique_name = speaker_data.get("unique_name")
        if not unique_name:
            raise HTTPException(status_code=500, detail="Speaker unique name missing.")

    # Try logging in with the old password to verify it
    try:
        await api_validate_credentials({"unique_name": unique_name, "password": old_password})
    except HTTPException as e:
        if e.status_code == 401:
            raise HTTPException(status_code=401, detail="Old password is incorrect.")
        else:
            raise

    # Change the password via the API using PATCH ?resource=speakers&id=speaker_id
    async with httpx.AsyncClient(follow_redirects=True, timeout=10) as client:
        headers = await auth_headers()
        response = await client.patch(
            API_URL,
            params={"resource": "speakers", "id": speaker_id},
            json={"password": new_password},
            headers=headers,
        )
        if response.status_code != 200:
            raise HTTPException(status_code=500, detail="Failed to change password.")
        data = response.json()
        if not data.get("success"):
            raise HTTPException(status_code=500, detail="Password change unsuccessful.")

    # If we reach here, the password change was successful, return True
    return True


def format_date(value) -> str:
    """Converts YYYY-MM-DD to DD/MM/YYYY. Never raises."""
    if not isinstance(value, str) or not value:
        return "Unknown Date"
    try:
        return datetime.strptime(value, "%Y-%m-%d").strftime("%d/%m/%Y")
    except ValueError:
        return value

def build_attendance_value(records: list) -> str:
    """Builds an embed field value that always respects Discord's 1-1024 char limit."""
    lines = []
    for record in records:
        if isinstance(record, dict):
            date = format_date(record.get("session_date"))
            status = record.get("status") or "Present"
            session = record.get("session_name") or ""
            lines.append(f"• **{date}** - {status}" + (f" ({session})" if session else ""))
        else:
            lines.append(f"• **{record}**")

    if not lines:
        return "No attendance records found."

    value = "\n".join(lines[:15])
    if len(value) > 1024:
        value = value[:1021] + "..."
    return value

async def resolve_channel(channel_id: str):
    if not channel_id.isdigit():
        raise HTTPException(status_code=400, detail="Channel ID must be numeric.")

    cid = int(channel_id)
    channel = bot.get_channel(cid)
    if channel is None:
        try:
            channel = await bot.fetch_channel(cid)
        except discord.NotFound:
            raise HTTPException(status_code=404, detail="Channel not found.")
        except discord.Forbidden:
            raise HTTPException(status_code=403, detail="Bot cannot access channel.")

    if not hasattr(channel, "send"):
        raise HTTPException(status_code=400, detail="Channel cannot receive messages.")
    return channel

async def _post_form_and_print_pdf(export_url: str, fields: dict) -> bytes:
    """Opens the export page, POSTs `fields` through a generated form and prints
    the result to PDF. Values are passed to the browser as arguments (not pasted
    into the JS), so quotes in a password can't break it."""
    async with async_playwright() as p:
        browser = await p.chromium.launch(headless=True)
        try:
            context = await browser.new_context()
            page = await context.new_page()

            await page.goto(export_url)

            await page.evaluate(
                """([action, fields]) => {
                    const form = document.createElement('form');
                    form.method = 'POST';
                    form.action = action;

                    for (const [key, value] of Object.entries(fields)) {
                        const input = document.createElement('input');
                        input.type = 'hidden';
                        input.name = key;
                        input.value = value;
                        form.appendChild(input);
                    }

                    document.body.appendChild(form);
                    form.submit();
                }""",
                [export_url, fields],
            )

            await page.wait_for_load_state("networkidle")
            return await page.pdf(format="A4", print_background=True)
        finally:
            await browser.close()

async def render_member_pdf(member_id: str, unique_name: str, password: str) -> bytes:
    """Export request for speakers: POSTs member_id / unique_name / password."""
    return await _post_form_and_print_pdf(
        "https://hainu.fr/englishspeakers/public/export_member_pdf.php",
        {
            "member_id": member_id,
            "unique_name": unique_name,
            "password": password,
        },
    )

async def render_admin_pdf(admin_id: str, email: str, password: str) -> bytes:
    """Export request for admins: POSTs admin_id / email / password."""
    return await _post_form_and_print_pdf(
        "https://hainu.fr/englishspeakers/common/export_admin_pdf.php",
        {
            "admin_id": admin_id,
            "email": email,
            "password": password,
        },
    )

async def generate_member_pdf(member_id: str, unique_name: str, password: str) -> bytes:
    credentials_valid = await login_speaker_student_portal(unique_name, password)
    if not credentials_valid:
        raise HTTPException(status_code=401, detail="Invalid credentials.")

    return await render_member_pdf(member_id, unique_name, password)

async def generate_admin_member_pdf(
    member_id: str, admin_unique_name: str, email: str, password: str
) -> bytes:
    login = await login_admin_portal(email, password)

    # The credentials must belong to the admin account linked to this Discord user
    if str(login.get("user", {}).get("id")) != str(member_id):
        raise HTTPException(
            status_code=401,
            detail="These credentials don't match your linked admin account.",
        )

    return await render_admin_pdf(member_id, email, password)

async def find_admin_by_discord(author) -> Optional[dict]:
    """Look up an admin account by Discord username.
    Returns the admin dict, or None if there is no match."""
    candidates = []
    for name in (author.name, str(author)):
        if name and name not in candidates:
            candidates.append(name)

    async with httpx.AsyncClient(follow_redirects=True, timeout=10.0) as client:
        for candidate in candidates:
            response = None
            for attempt in range(2):
                headers = await auth_headers(force_refresh=(attempt == 1))
                response = await client.get(
                    API_URL,
                    params={"resource": "admins", "discord_username": candidate},
                    headers=headers,
                )
                if response.status_code != 401:
                    break

            if response.status_code == 404:
                continue  # not an admin under this name, try the next one

            response.raise_for_status()
            data = response.json()
            if data.get("success") and data.get("admin"):
                return data["admin"]

    return None

# ---------- Formatting helpers ----------

def truncate(text, limit: int) -> str:
    text = str(text or "")
    return text if len(text) <= limit else text[: limit - 3] + "..."

def parse_api_datetime(value) -> Optional[datetime]:
    """Parses 'YYYY-MM-DD[ HH:MM[:SS]]' coming from the API (Paris time). None if invalid."""
    if not isinstance(value, str) or not value:
        return None
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d"):
        try:
            return datetime.strptime(value, fmt).replace(tzinfo=PARIS)
        except ValueError:
            continue
    return None

def discord_ts(dt: datetime, style: str = "f") -> str:
    return f"<t:{int(dt.timestamp())}:{style}>"

def progress_bar(percent: int, size: int = 12) -> str:
    filled = max(0, min(size, round(size * percent / 100)))
    return "█" * filled + "░" * (size - filled)

def speaker_id_of(speaker: dict) -> str:
    return str(speaker.get("id") or speaker.get("member_id"))

def display_name_of(record: dict, user) -> str:
    return (
        record.get("full_name")
        or " ".join(filter(None, [record.get("first_name"), record.get("last_name")]))
        or record.get("username")
        or user.display_name
    )

def describe_error(exc: Exception) -> str:
    if isinstance(exc, HTTPException):
        return str(exc.detail)
    if isinstance(exc, httpx.HTTPError):
        return "The server could not be reached. Please try again later."
    print(f"[error] {exc!r}")
    return "Unexpected error. Please try again later."

# ---------- Embed helpers ----------

def base_embed(
    title: str,
    description: Optional[str] = None,
    user=None,
    color: Optional[discord.Color] = None,
) -> discord.Embed:
    """Common look for every embed: author line, timestamp and footer."""
    embed = discord.Embed(
        title=title,
        description=description,
        color=color or discord.Color.blue(),
        timestamp=datetime.now(timezone.utc),
    )
    if user is not None:
        embed.set_author(name=user.display_name, icon_url=user.display_avatar.url)
    embed.set_footer(text="English Speakers Association")
    return embed

def error_embed(message: str, title: str = "Something went wrong") -> discord.Embed:
    return discord.Embed(title=title, description=message, color=discord.Color.red())

def success_embed(message: str, title: str) -> discord.Embed:
    return discord.Embed(title=title, description=message, color=discord.Color.green())

async def fail(ctx: commands.Context, message: str, title: str = "Something went wrong"):
    await ctx.send(embed=error_embed(message, title), ephemeral=True)

async def reply(ctx: commands.Context, embed: discord.Embed, view=None, ephemeral: bool = True):
    kwargs = {"embed": embed, "ephemeral": ephemeral}
    if view is not None:
        kwargs["view"] = view
    message = await ctx.send(**kwargs)
    if isinstance(view, OwnedView):
        view.sent_message = message
    return message

# ---------- Views (buttons) ----------

class OwnedView(discord.ui.View):
    """A view only the person who ran the command can use. Buttons are disabled on timeout."""

    def __init__(self, owner_id: int, timeout: float = 180):
        super().__init__(timeout=timeout)
        self.owner_id = owner_id
        self.sent_message = None

    async def interaction_check(self, interaction: discord.Interaction) -> bool:
        if interaction.user.id != self.owner_id:
            await interaction.response.send_message(
                embed=error_embed("These buttons belong to someone else. Run the command yourself.", "Not your menu"),
                ephemeral=True,
            )
            return False
        return True

    async def on_error(self, interaction: discord.Interaction, error: Exception, item) -> None:
        # discord.py swallows view errors silently, which shows up as "didn't respond in time".
        print(f"[view error] {type(self).__name__}: {error!r}")
        traceback.print_exception(type(error), error, error.__traceback__)
        embed = error_embed("That button failed. Please run the command again.")
        try:
            if interaction.response.is_done():
                await interaction.followup.send(embed=embed, ephemeral=True)
            else:
                await interaction.response.send_message(embed=embed, ephemeral=True)
        except Exception:
            pass

    async def on_timeout(self):
        for child in self.children:
            if isinstance(child, discord.ui.Button) and child.url:
                continue  # link buttons stay clickable
            child.disabled = True
        if self.sent_message is not None:
            try:
                await self.sent_message.edit(view=self)
            except Exception:
                pass

def link_view(*links) -> discord.ui.View:
    """A view made only of link buttons: (label, url) pairs."""
    view = discord.ui.View(timeout=900)
    for label, url in links:
        view.add_item(discord.ui.Button(label=label, url=url))
    return view

class PagedView(OwnedView):
    """Previous / Next buttons. `loader(page)` is an async function returning (embed, total_pages)."""

    def __init__(self, owner_id: int, loader, total_pages: int, links=()):
        super().__init__(owner_id)
        self.loader = loader
        self.page = 1
        self.total_pages = max(1, total_pages)
        if self.total_pages <= 1:
            for item in (self.prev_button, self.indicator, self.next_button):
                self.remove_item(item)
        for label, url in links:
            self.add_item(discord.ui.Button(label=label, url=url))
        self._sync()

    def _sync(self):
        self.prev_button.disabled = self.page <= 1
        self.next_button.disabled = self.page >= self.total_pages
        self.indicator.label = f"{self.page} / {self.total_pages}"

    async def _go(self, interaction: discord.Interaction, page: int):
        await interaction.response.defer()
        try:
            embed, total_pages = await self.loader(page)
        except Exception as e:
            await interaction.followup.send(embed=error_embed(describe_error(e)), ephemeral=True)
            return
        self.page = page
        self.total_pages = max(1, total_pages)
        self._sync()
        await interaction.edit_original_response(embed=embed, view=self)

    @discord.ui.button(label="Previous", style=discord.ButtonStyle.secondary, row=0)
    async def prev_button(self, interaction: discord.Interaction, button: discord.ui.Button):
        await self._go(interaction, self.page - 1)

    @discord.ui.button(label="1 / 1", style=discord.ButtonStyle.secondary, disabled=True, row=0)
    async def indicator(self, interaction: discord.Interaction, button: discord.ui.Button):
        pass

    @discord.ui.button(label="Next", style=discord.ButtonStyle.secondary, row=0)
    async def next_button(self, interaction: discord.Interaction, button: discord.ui.Button):
        await self._go(interaction, self.page + 1)

def make_paged_view(owner_id: int, loader, total_pages: int, links=()):
    if total_pages <= 1 and not links:
        return None
    return PagedView(owner_id, loader, total_pages, links)

class RefreshView(OwnedView):
    """A Refresh button. `loader()` is an async function returning an embed."""

    def __init__(self, owner_id: int, loader, links=()):
        super().__init__(owner_id)
        self.loader = loader
        for label, url in links:
            self.add_item(discord.ui.Button(label=label, url=url))

    @discord.ui.button(label="Refresh", style=discord.ButtonStyle.secondary)
    async def refresh_button(self, interaction: discord.Interaction, button: discord.ui.Button):
        await interaction.response.defer()
        try:
            embed = await self.loader()
        except Exception as e:
            await interaction.followup.send(embed=error_embed(describe_error(e)), ephemeral=True)
            return
        await interaction.edit_original_response(embed=embed, view=self)

async def send_refreshable(ctx: commands.Context, loader, links=()):
    try:
        embed = await loader()
    except Exception as e:
        await fail(ctx, describe_error(e))
        return
    await reply(ctx, embed, RefreshView(ctx.author.id, loader, links))

async def open_paged(interaction: discord.Interaction, loader):
    """Button action: opens a paged embed as a new private message."""
    await interaction.response.defer(ephemeral=True, thinking=True)
    try:
        embed, total_pages = await loader(1)
    except Exception as e:
        await interaction.followup.send(embed=error_embed(describe_error(e)), ephemeral=True)
        return
    view = make_paged_view(interaction.user.id, loader, total_pages)
    kwargs = {"embed": embed, "ephemeral": True, "wait": True}
    if view is not None:
        kwargs["view"] = view
    message = await interaction.followup.send(**kwargs)
    if view is not None:
        view.sent_message = message

# ---------- Account building blocks ----------

async def resolve_account(user):
    """Returns ('Speaker' | 'Admin', record) or None when nothing is linked.
    Raises if the speakers list cannot be fetched."""
    speakers = await fetch_speakers()
    speaker = find_speaker_by_discord(speakers, user)
    if speaker:
        return "Speaker", speaker
    try:
        admin = await find_admin_by_discord(user)
    except Exception as e:
        print(f"[account] admin lookup failed: {e}")
        admin = None
    if admin:
        return "Admin", admin
    return None

async def points_summary(account_type: str, record: dict):
    """Returns (points shown, cap). Admins get 3 extra points and a cap raised by 3.
    Either value is None when unavailable."""
    max_points = await get_max_points()
    if max_points is None:
        max_points = 9
    is_admin = account_type == "Admin"
    points_number = to_number(record.get("points"), None)
    if points_number is None:
        return None, None
    cap = max_points + 3 if is_admin else max_points
    if is_admin:
        points_number += 3
    return min(points_number, cap), cap

def history_loader(user, speaker: dict):
    async def load(page: int):
        data = await api_request(
            "GET",
            {
                "resource": "speakers",
                "id": speaker_id_of(speaker),
                "action": "points",
                "page": page,
                "limit": HISTORY_PAGE_SIZE,
            },
        )
        lines = []
        for entry in data.get("history", []):
            change = to_number(entry.get("points_change"), 0)
            sign = "+" if change > 0 else ""
            created = parse_api_datetime(entry.get("created_at"))
            when = discord_ts(created, "d") if created else "unknown date"
            lines.append(
                f"**{sign}{change}**  {truncate(entry.get('reason') or 'No reason given', 100)}  -  {when}"
            )

        pagination = data.get("pagination") or {}
        total_pages = int(to_number(pagination.get("total_pages"), 1) or 1)
        embed = base_embed("Points History", "\n".join(lines) or "No point changes yet.", user=user)
        embed.add_field(name="Current points", value=str(speaker.get("points", 0)), inline=True)
        embed.add_field(name="Entries", value=str(pagination.get("total", len(lines))), inline=True)
        return embed, total_pages
    return load

def attendance_loader(user, speaker_id: str):
    async def load(page: int):
        data = await api_request(
            "GET",
            {"resource": "speakers", "id": speaker_id, "page": page, "limit": ATTENDANCE_PAGE_SIZE},
        )
        speaker = data.get("speaker") or {}
        records = speaker.get("attendance") or []
        pagination = data.get("pagination") or {}
        total_pages = int(to_number(pagination.get("total_pages"), 1) or 1)

        embed = base_embed(f"Attendance - {display_name_of(speaker, user)}", user=user)
        embed.add_field(name="Class", value=speaker.get("class") or "N/A", inline=True)
        embed.add_field(name="Points", value=str(speaker.get("points", 0)), inline=True)
        embed.add_field(name="Sessions attended", value=str(pagination.get("total", len(records))), inline=True)
        embed.add_field(name="Sessions", value=build_attendance_value(records), inline=False)
        return embed, total_pages
    return load

async def build_points_embed(user, account_type: str, record: dict) -> discord.Embed:
    shown, cap = await points_summary(account_type, record)
    embed = base_embed("Points Balance", user=user)
    if shown is None:
        embed.description = "Points are not available right now."
    else:
        percent = min(100, int(shown / cap * 100)) if cap else 0
        embed.description = f"`{progress_bar(percent)}`\n**{shown} / {cap}** points"
    embed.add_field(name="Name", value=display_name_of(record, user), inline=True)
    embed.add_field(name="Class", value=record.get("class") or "N/A", inline=True)
    embed.add_field(name="Account", value=account_type, inline=True)
    return embed

async def build_me_embed(user, account_type: str, record: dict) -> discord.Embed:
    full_name = display_name_of(record, user)
    shown, cap = await points_summary(account_type, record)
    display_points = "N/A" if shown is None else f"{shown} / {cap}"

    embed = base_embed(f"Account - {full_name}", user=user)
    embed.set_thumbnail(url=user.display_avatar.url)
    embed.add_field(name="Account type", value=account_type, inline=True)
    embed.add_field(name="Member ID", value=str(record.get("id") or record.get("member_id")), inline=True)
    embed.add_field(name="Class", value=record.get("class") or "N/A", inline=True)
    embed.add_field(name="First name", value=record.get("first_name") or "N/A", inline=True)
    embed.add_field(name="Last name", value=record.get("last_name") or "N/A", inline=True)
    embed.add_field(name="Unique name", value=record.get("unique_name") or record.get("username") or "N/A", inline=True)
    embed.add_field(name="Points", value=display_points, inline=True)
    embed.add_field(name="Discord username", value=record.get("discord_username") or "Not linked", inline=True)
    embed.add_field(name="", value=" ", inline=True)  # empty field for spacing
    return embed

class AccountView(OwnedView):
    """Buttons shown under /me and /points."""

    def __init__(self, user, account_type: str, record: dict):
        super().__init__(user.id)
        self.user = user
        self.record = record
        if account_type != "Speaker":
            self.remove_item(self.history_button)
            self.remove_item(self.attendance_button)
        portal_label, portal_url = (
            ("Student portal", STUDENT_LOGIN_URL) if account_type == "Speaker" else ("Admin portal", ADMIN_LOGIN_URL)
        )
        self.add_item(discord.ui.Button(label=portal_label, url=portal_url))

    @discord.ui.button(label="Points history", style=discord.ButtonStyle.primary)
    async def history_button(self, interaction: discord.Interaction, button: discord.ui.Button):
        await open_paged(interaction, history_loader(self.user, self.record))

    @discord.ui.button(label="Attendance", style=discord.ButtonStyle.secondary)
    async def attendance_button(self, interaction: discord.Interaction, button: discord.ui.Button):
        await open_paged(interaction, attendance_loader(self.user, speaker_id_of(self.record)))

async def send_account_followup(interaction: discord.Interaction, builder):
    """Button action: shows an account embed (me / points) as a new private message."""
    await interaction.response.defer(ephemeral=True, thinking=True)
    try:
        account = await resolve_account(interaction.user)
        if not account:
            await interaction.followup.send(
                embed=error_embed("No account is linked to your Discord username.", "Account not linked"),
                ephemeral=True,
            )
            return
        account_type, record = account
        embed = await builder(interaction.user, account_type, record)
    except Exception as e:
        await interaction.followup.send(embed=error_embed(describe_error(e)), ephemeral=True)
        return
    view = AccountView(interaction.user, account_type, record)
    view.sent_message = await interaction.followup.send(embed=embed, view=view, ephemeral=True, wait=True)

# ---------- Modals ----------

class PDFAuthModal(discord.ui.Modal, title="Export Member PDF"):
    unique_name = discord.ui.TextInput(
        label="Unique Name",
        placeholder="Enter your unique name...",
        required=True
    )
    password = discord.ui.TextInput(
        label="Password",
        style=discord.TextStyle.short,
        placeholder="Enter your password...",
        required=True
    )

    def __init__(self, member_id: str):
        super().__init__()
        self.member_id = member_id

    async def on_submit(self, interaction: discord.Interaction):
        # Loading message (ephemeral), replaced by the PDF afterwards
        await interaction.response.send_message(
            "Generating your PDF report, please wait...",
            ephemeral=True
        )

        try:
            pdf_bytes = await generate_member_pdf(
                member_id=self.member_id,
                unique_name=self.unique_name.value,
                password=self.password.value
            )

            file = discord.File(
                fp=io.BytesIO(pdf_bytes),
                filename=f"member_report_{self.member_id}.pdf"
            )

            await interaction.edit_original_response(
                content="Here is your exported PDF report:",
                attachments=[file]
            )
        except Exception as e:
            await interaction.edit_original_response(
                content=f"Error generating PDF. Please check your credentials and try again.\nDetails: {str(e)}",
                attachments=[]
            )

class AdminPDFAuthModal(discord.ui.Modal, title="Export Admin PDF"):
    email = discord.ui.TextInput(
        label="Email",
        placeholder="Enter your admin email...",
        required=True
    )
    password = discord.ui.TextInput(
        label="Password",
        style=discord.TextStyle.short,
        placeholder="Enter your password...",
        required=True
    )

    def __init__(self, member_id: str, admin_unique_name: str = ""):
        super().__init__()
        self.member_id = member_id
        self.admin_unique_name = admin_unique_name

    async def on_submit(self, interaction: discord.Interaction):
        # Loading message (ephemeral), replaced by the PDF afterwards
        await interaction.response.send_message(
            "Generating your PDF report, please wait...",
            ephemeral=True
        )

        try:
            pdf_bytes = await generate_admin_member_pdf(
                member_id=self.member_id,
                admin_unique_name=self.admin_unique_name,
                email=self.email.value.strip(),
                password=self.password.value
            )

            file = discord.File(
                fp=io.BytesIO(pdf_bytes),
                filename=f"admin_report_{self.member_id}.pdf"
            )

            await interaction.edit_original_response(
                content="Here is your exported PDF report:",
                attachments=[file]
            )
        except Exception as e:
            await interaction.edit_original_response(
                content=f"Error generating PDF. Please check your credentials and try again.\nDetails: {str(e)}",
                attachments=[]
            )

class ChangePasswordModal(discord.ui.Modal, title="Change Account Password"):
    old_password = discord.ui.TextInput(
        label="Old Password",
        style=discord.TextStyle.short,
        placeholder="Enter your current password...",
        required=True
    )
    new_password = discord.ui.TextInput(
        label="New Password",
        style=discord.TextStyle.short,
        placeholder="Enter your new password...",
        required=True
    )

    def __init__(self, member_id: str):
        super().__init__()
        self.member_id = member_id

    async def on_submit(self, interaction: discord.Interaction):
        try:
            success = await change_speaker_password(
                old_password=self.old_password.value,
                new_password=self.new_password.value,
                speaker_id=self.member_id
            )
            if success:
                await interaction.response.send_message(
                    embed=success_embed("Your password has been changed successfully.", "Password updated"),
                    ephemeral=True
                )
            else:
                await interaction.response.send_message(
                    embed=error_embed("Failed to change password. Please check your credentials and try again."),
                    ephemeral=True
                )
        except HTTPException as e:
            await interaction.response.send_message(
                embed=error_embed(str(e.detail)),
                ephemeral=True
            )

# ---------- Bot Commands: account ----------

@bot.hybrid_command(
    name="points",
    description="Check your points balance automatically using your linked Discord account."
)
async def points(ctx: commands.Context):
    # Ephemeral defer: the ephemeral flag of later messages is ignored otherwise.
    await ctx.defer(ephemeral=True)

    try:
        account = await resolve_account(ctx.author)
        if not account:
            await fail(ctx, "No account is linked to your Discord username.", "Account not linked")
            return
        account_type, record = account
        embed = await build_points_embed(ctx.author, account_type, record)
    except Exception as e:
        await fail(ctx, describe_error(e))
        return

    await reply(ctx, embed, AccountView(ctx.author, account_type, record))

@bot.hybrid_command(name="me", description="Get all available information about your English Speakers account.")
async def me(ctx: commands.Context):
    await ctx.defer(ephemeral=True)

    try:
        account = await resolve_account(ctx.author)
        if not account:
            await fail(ctx, "No account is linked to your Discord username.", "Account not linked")
            return
        account_type, record = account
        embed = await build_me_embed(ctx.author, account_type, record)
    except Exception as e:
        await fail(ctx, describe_error(e))
        return

    await reply(ctx, embed, AccountView(ctx.author, account_type, record))

@bot.hybrid_command(name="history", description="See your point changes and the reason for each.")
async def history(ctx: commands.Context):
    await ctx.defer(ephemeral=True)

    try:
        account = await resolve_account(ctx.author)
    except Exception as e:
        await fail(ctx, describe_error(e))
        return

    if not account or account[0] != "Speaker":
        await fail(ctx, "This command is for speakers: no speaker account is linked to your Discord username.", "Account not linked")
        return

    loader = history_loader(ctx.author, account[1])
    try:
        embed, total_pages = await loader(1)
    except Exception as e:
        await fail(ctx, describe_error(e))
        return

    await reply(ctx, embed, make_paged_view(ctx.author.id, loader, total_pages))

@bot.hybrid_command(name="attendance", description="Check your attendance record.")
async def attendance(ctx: commands.Context):
    # The ephemeral defer already shows the "thinking" state, no extra message needed.
    await ctx.defer(ephemeral=True)

    try:
        account = await resolve_account(ctx.author)
    except Exception as e:
        await fail(ctx, describe_error(e))
        return

    if not account:
        await fail(ctx, "No account is linked to your Discord username.", "Account not linked")
        return

    account_type, record = account

    # ----- Admin path -----
    if account_type == "Admin":
        try:
            attendance_list = await fetch_admin_attendance(str(record.get("id")))
        except Exception as e:
            print(f"[attendance] admin attendance failed: {e}")
            await fail(ctx, "Unable to retrieve admin attendance at this time. Please try again later.")
            return

        if not attendance_list:
            await fail(ctx, "No attendance record found for this admin account.", "Nothing to show")
            return

        total = len(attendance_list)
        shown = sorted(attendance_list, key=lambda x: x.get("session_date", ""), reverse=True)[:5]

        embed = base_embed(f"Attendance - {display_name_of(record, ctx.author)}", user=ctx.author)
        if total > 5:
            embed.description = f"Showing the 5 most recent records out of {total}."
        embed.add_field(name=f"Attendance ({len(shown)})", value=build_attendance_value(shown), inline=False)

        links = [("Admin portal", ADMIN_LOGIN_URL)] if total > 5 else ()
        view = link_view(*links) if links else None
        await reply(ctx, embed, view)
        return

    # ----- Speaker path -----
    if not (record.get("id") or record.get("member_id")):
        await fail(ctx, "Invalid speaker account data (missing ID).")
        return

    loader = attendance_loader(ctx.author, speaker_id_of(record))
    try:
        embed, total_pages = await loader(1)
    except Exception as e:
        await fail(ctx, describe_error(e))
        return

    view = make_paged_view(ctx.author.id, loader, total_pages, links=[("Student portal", STUDENT_LOGIN_URL)])
    await reply(ctx, embed, view)

@bot.tree.command(name="change_password", description="Change your English Speakers account password.")
async def change_password(interaction: discord.Interaction):
    try:
        speakers = await fetch_speakers()
    except Exception as e:
        await interaction.response.send_message(embed=error_embed(describe_error(e)), ephemeral=True)
        return

    matched_speaker = find_speaker_by_discord(speakers, interaction.user)

    if not matched_speaker:
        try:
            admin = await find_admin_by_discord(interaction.user)
        except Exception as e:
            print(f"[change_password] admin lookup failed: {e}")
            admin = None

        if admin:
            msg = "Admin accounts cannot change their password through this bot. Please use the website to manage your admin account."
        else:
            msg = "No account is linked to your Discord username. Please ensure your Discord username is linked to your English Speakers account."
        await interaction.response.send_message(embed=error_embed(msg, "Cannot change password"), ephemeral=True)
        return

    speaker_id = str(matched_speaker.get("id") or matched_speaker.get("member_id"))
    await interaction.response.send_modal(ChangePasswordModal(member_id=speaker_id))

@bot.tree.command(name="pdf", description="Prompt for credentials and export your member PDF.")
async def pdf_command(interaction: discord.Interaction):
    try:
        speakers = await fetch_speakers()
    except Exception as e:
        await interaction.response.send_message(embed=error_embed(describe_error(e)), ephemeral=True)
        return

    matched_speaker = find_speaker_by_discord(speakers, interaction.user)

    if matched_speaker:
        speaker_id = str(matched_speaker.get("id") or matched_speaker.get("member_id"))
        await interaction.response.send_modal(PDFAuthModal(member_id=speaker_id))
        return

    # Not a speaker -> check whether this Discord account belongs to an admin
    try:
        admin = await find_admin_by_discord(interaction.user)
    except Exception as e:
        print(f"[pdf] admin lookup failed: {e}")
        admin = None

    if admin:
        await interaction.response.send_modal(
            AdminPDFAuthModal(
                member_id=str(admin.get("id")),
                admin_unique_name=admin.get("unique_name") or "",
            )
        )
        return

    await interaction.response.send_message(
        embed=error_embed("No account is linked to your Discord account.", "Account not linked"),
        ephemeral=True
    )

# ---------- Bot Commands: goals, calendar, sessions, events, open ----------

GOAL_STATUS_LABELS = {"active": "Active", "completed": "Completed", "archived": "Archived"}

def goal_field(goal: dict) -> tuple:
    """Returns (field name, field value) for a goal."""
    current = to_number(goal.get("current_value"), 0)
    target = to_number(goal.get("target_value"), 1) or 1
    percent = max(0, min(100, int(current / target * 100)))
    status = GOAL_STATUS_LABELS.get(goal.get("status"), "Active")
    value = f"`{progress_bar(percent)}` **{percent}%**\n{current} / {target}  |  {status}"
    if goal.get("deadline"):
        value += f"  |  Due {format_date(goal['deadline'])}"
    return truncate(goal.get("title") or "Untitled goal", 250), value

def goals_loader(user, speaker: dict):
    async def load():
        data = await api_request("GET", {"resource": "goals", "speaker_id": speaker_id_of(speaker)})
        goal_list = data.get("goals", [])
        embed = base_embed("Goals", user=user)
        if not goal_list:
            embed.description = "You have no goals yet. Goals are created and edited on the student portal."
            return embed

        counts = {"active": 0, "completed": 0, "archived": 0}
        for goal in goal_list:
            counts[goal.get("status") if goal.get("status") in counts else "active"] += 1
        summary = f"{counts['active']} active  |  {counts['completed']} completed  |  {counts['archived']} archived"
        if len(goal_list) > 12:
            summary += f"\nShowing 12 of {len(goal_list)} goals."
        embed.description = summary

        for goal in goal_list[:12]:
            name, value = goal_field(goal)
            embed.add_field(name=name, value=value, inline=False)
        return embed
    return load

@bot.hybrid_command(name="goals", description="See your personal goals and their progress.")
async def goals(ctx: commands.Context):
    await ctx.defer(ephemeral=True)

    try:
        account = await resolve_account(ctx.author)
    except Exception as e:
        await fail(ctx, describe_error(e))
        return
    if not account or account[0] != "Speaker":
        await fail(ctx, "This command is for speakers: no speaker account is linked to your Discord username.", "Account not linked")
        return

    await send_refreshable(
        ctx,
        goals_loader(ctx.author, account[1]),
        links=[("Manage goals", STUDENT_LOGIN_URL)],
    )

async def build_calendar_embed(user, speaker: dict, days: int) -> discord.Embed:
    now = datetime.now(PARIS)
    data = await api_request(
        "GET",
        {
            "resource": "calendar",
            "speaker_id": speaker_id_of(speaker),
            "from": now.strftime("%Y-%m-%d %H:%M:%S"),
            "to": (now + timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S"),
        },
    )
    items = data.get("events", [])
    embed = base_embed(f"Calendar - next {days} days", user=user)
    if not items:
        embed.description = "Nothing planned in this period."
        return embed

    if len(items) > 12:
        embed.description = f"Showing 12 of {len(items)} events."
    for item in items[:12]:
        start = parse_api_datetime(item.get("start_at"))
        end = parse_api_datetime(item.get("end_at"))
        when = f"{discord_ts(start, 'f')} to {discord_ts(end, 't')}" if start and end else "Date unavailable"
        value = f"`{item.get('category') or 'other'}`  |  {when}"
        if item.get("description"):
            value += f"\n{truncate(item['description'], 150)}"
        embed.add_field(name=truncate(item.get("title") or "Untitled", 250), value=value, inline=False)
    return embed

class CalendarView(OwnedView):
    """Range buttons (7 / 14 / 30 days) for /calendar."""

    def __init__(self, user, speaker: dict, days: int):
        super().__init__(user.id)
        self.user = user
        self.speaker = speaker
        self.days = days
        self.range_buttons = {}
        for option in (7, 14, 30):
            button = discord.ui.Button(label=f"{option} days")
            button.callback = self._make_callback(option)
            self.range_buttons[option] = button
            self.add_item(button)
        self.add_item(discord.ui.Button(label="Manage calendar", url=STUDENT_LOGIN_URL))
        self._sync()

    def _sync(self):
        for option, button in self.range_buttons.items():
            selected = option == self.days
            button.style = discord.ButtonStyle.primary if selected else discord.ButtonStyle.secondary
            button.disabled = selected

    def _make_callback(self, days: int):
        async def callback(interaction: discord.Interaction):
            await interaction.response.defer()
            try:
                embed = await build_calendar_embed(self.user, self.speaker, days)
            except Exception as e:
                await interaction.followup.send(embed=error_embed(describe_error(e)), ephemeral=True)
                return
            self.days = days
            self._sync()
            await interaction.edit_original_response(embed=embed, view=self)
        return callback

@bot.hybrid_command(name="calendar", description="See your personal calendar for the coming days.")
@app_commands.describe(days="How many days ahead to show (1-90, default 14).")
async def calendar_command(ctx: commands.Context, days: int = 14):
    await ctx.defer(ephemeral=True)

    try:
        account = await resolve_account(ctx.author)
    except Exception as e:
        await fail(ctx, describe_error(e))
        return
    if not account or account[0] != "Speaker":
        await fail(ctx, "This command is for speakers: no speaker account is linked to your Discord username.", "Account not linked")
        return

    days = max(1, min(90, days))
    try:
        embed = await build_calendar_embed(ctx.author, account[1], days)
    except Exception as e:
        await fail(ctx, describe_error(e))
        return
    await reply(ctx, embed, CalendarView(ctx.author, account[1], days))

def sessions_loader(user):
    async def load():
        data = await api_request("GET", {"resource": "sessions"})

        today = datetime.now(PARIS).date()
        upcoming, past = [], []
        for session in data.get("sessions", []):
            parsed = parse_api_datetime(session.get("session_date"))
            if not parsed:
                continue
            (upcoming if parsed.date() >= today else past).append((parsed, session))

        upcoming.sort(key=lambda item: item[0])
        past.sort(key=lambda item: item[0], reverse=True)
        upcoming = upcoming[:3]
        past = past[:3]

        embed = base_embed("Sessions", user=user)
        if not upcoming and not past:
            embed.description = "No sessions found."
            return embed

        if upcoming:
            embed.add_field(
                name="Next sessions",
                value="\n".join(f"{discord_ts(dt, 'D')} ({discord_ts(dt, 'R')})" for dt, _ in upcoming),
                inline=False,
            )

            # Events linked to the very next session (best effort)
            next_session = upcoming[0][1]
            try:
                linked = await api_request(
                    "GET", {"resource": "sessions", "id": next_session.get("id"), "action": "events"}
                )
                event_lines = []
                for ev in linked.get("events", [])[:5]:
                    cancelled = to_number(ev.get("cancelled"), 0)
                    name = truncate(ev.get("event_name"), 60)
                    location = f" ({truncate(ev.get('event_location'), 40)})" if ev.get("event_location") else ""
                    event_lines.append(f"~~{name}{location}~~ (cancelled)" if cancelled else f"{name}{location}")
                if event_lines:
                    embed.add_field(name="Linked to the next session", value="\n".join(event_lines), inline=False)
            except Exception as e:
                print(f"[sessions] linked events lookup failed: {e}")

        if past:
            embed.add_field(
                name="Latest sessions",
                value="\n".join(discord_ts(dt, "D") for dt, _ in past),
                inline=False,
            )
        return embed
    return load

@bot.hybrid_command(name="sessions", description="See the next and the latest association sessions.")
async def sessions_command(ctx: commands.Context):
    await ctx.defer(ephemeral=True)
    await send_refreshable(ctx, sessions_loader(ctx.author))

def open_loader(user, speaker: dict):
    async def load():
        data = await api_request("GET", {"resource": "open"})

        speaker_class = (speaker.get("class") or "").strip().lower()
        now = datetime.now(PARIS)
        embed = base_embed("Submission Windows (OPEN)", user=user)
        count = 0

        for item in data.get("open", []):
            if speaker_class and (item.get("classe") or "").strip().lower() != speaker_class:
                continue

            opening = parse_api_datetime(item.get("date_ouverture"))
            closing = parse_api_datetime(item.get("date_fermeture"))
            if closing and closing < now:
                continue  # already closed

            if opening and closing and opening <= now <= closing:
                status = f"Open now, closes {discord_ts(closing, 'R')} ({discord_ts(closing, 'f')})"
            elif opening and opening > now:
                status = f"Opens {discord_ts(opening, 'R')} ({discord_ts(opening, 'f')})"
            else:
                status = "Dates unavailable"

            embed.add_field(
                name=truncate(item.get("rendu") or "Submission", 250),
                value=f"{item.get('classe') or 'N/A'}  |  {item.get('regime') or 'N/A'}\n{status}",
                inline=False,
            )
            count += 1
            if count >= 10:
                break

        if count == 0:
            embed.description = "No open or upcoming submission windows for your class right now."
        return embed
    return load

@bot.hybrid_command(name="open", description="See the submission windows (OPEN) available for your class.")
async def open_command(ctx: commands.Context):
    await ctx.defer(ephemeral=True)

    try:
        account = await resolve_account(ctx.author)
    except Exception as e:
        await fail(ctx, describe_error(e))
        return
    if not account or account[0] != "Speaker":
        await fail(ctx, "This command is for speakers: no speaker account is linked to your Discord username.", "Account not linked")
        return

    await send_refreshable(ctx, open_loader(ctx.author, account[1]))

@bot.hybrid_command(name="events", description="Display upcoming events from the website's event calendar.")
async def events(ctx: commands.Context):
    await ctx.defer(ephemeral=True)

    try:
        data = await api_request("GET", {"resource": "events"})
    except Exception as e:
        await fail(ctx, describe_error(e))
        return

    today = datetime.now(PARIS).date()
    upcoming = []
    for event in data.get("events", []):
        raw_date = event.get("event_date") or ""
        parsed = parse_api_datetime(raw_date)
        if parsed and parsed.date() < today:
            continue  # skip past events
        upcoming.append((parsed, event))

    # Soonest first; events with an unreadable date go last
    upcoming.sort(key=lambda item: (item[0] is None, item[0] or datetime.max.replace(tzinfo=PARIS)))
    upcoming = upcoming[:50]

    if not upcoming:
        await fail(ctx, "No upcoming events found.", "Nothing to show")
        return

    total_pages = max(1, -(-len(upcoming) // EVENTS_PAGE_SIZE))

    async def load(page: int):
        start = (page - 1) * EVENTS_PAGE_SIZE
        embed = base_embed("Upcoming Events", user=ctx.author)
        for parsed, event in upcoming[start:start + EVENTS_PAGE_SIZE]:
            when = discord_ts(parsed, "D") if parsed else (event.get("event_date") or "Unknown date")
            description = (event.get("description") or "").strip() or "No description available."
            embed.add_field(
                name=truncate(event.get("event_name") or "Unnamed event", 250),
                value=f"{when}\n{truncate(description, 600)}",
                inline=False,
            )
        return embed, total_pages

    embed, _ = await load(1)
    await reply(ctx, embed, make_paged_view(ctx.author.id, load, total_pages))

# ---------- Bot Commands: community and resources ----------

def leaderboard_loader(user):
    async def load(page: int):
        data = await api_request(
            "GET",
            {"resource": "leaderboard", "page": page, "limit": LEADERBOARD_PAGE_SIZE},
        )
        pagination = data.get("pagination") or {}
        total_pages = int(to_number(pagination.get("total_pages"), 1) or 1)

        lines = []
        for row in data.get("leaderboard", []):
            rank = to_number(row.get("ranking"), 0)
            name = truncate(row.get("full_name") or "Anonymous", 40)
            class_name = f" ({row['class']})" if row.get("class") else ""
            lines.append(f"`{rank:>2}.`  {name}{class_name}  -  **{to_number(row.get('points'), 0)}** pts")

        embed = base_embed(
            "Leaderboard",
            "\n".join(lines) or "Nobody is on the leaderboard yet.",
            user=user,
        )
        embed.add_field(
            name="Appear on the leaderboard",
            value="Leaderboard visibility is managed on the student portal. Only speakers who opted in are listed.",
            inline=False,
        )
        return embed, total_pages
    return load

@bot.hybrid_command(name="leaderboard", description="See the top speakers (only those who opted in appear).")
async def leaderboard(ctx: commands.Context):
    await ctx.defer(ephemeral=True)

    loader = leaderboard_loader(ctx.author)
    try:
        embed, total_pages = await loader(1)
    except Exception as e:
        await fail(ctx, describe_error(e))
        return

    view = make_paged_view(
        ctx.author.id,
        loader,
        total_pages,
        links=[("Full leaderboard", LEADERBOARD_URL), ("Student portal", STUDENT_LOGIN_URL)],
    )
    await reply(ctx, embed, view)

@bot.hybrid_command(name="app", description="See the latest version of the Android app.")
async def app_release(ctx: commands.Context):
    await ctx.defer(ephemeral=True)

    try:
        data = await api_request("GET", {"resource": "releases", "id": "latest"})
    except HTTPException as e:
        if e.status_code == 404:
            await fail(ctx, "No published release found yet.", "Nothing to show")
        else:
            await fail(ctx, str(e.detail))
        return
    except Exception as e:
        await fail(ctx, describe_error(e))
        return

    release = data.get("release") or {}
    version = release.get("version_name") or "?"
    embed = base_embed(
        truncate(release.get("title") or f"English Speakers app v{version}", 250),
        truncate(release.get("summary"), 1000) or None,
        user=ctx.author,
    )
    embed.add_field(name="Version", value=str(version), inline=True)
    if release.get("min_android"):
        embed.add_field(name="Min. Android", value=str(release["min_android"]), inline=True)
    size = to_number(release.get("file_size"), None)
    if size:
        embed.add_field(name="Size", value=f"{size / (1024 * 1024):.1f} MB", inline=True)
    published = parse_api_datetime(release.get("published_at"))
    if published:
        embed.add_field(name="Published", value=discord_ts(published, "D"), inline=True)
    if to_number(release.get("mandatory"), 0):
        embed.add_field(name="Update", value="Mandatory", inline=True)
    if release.get("changelog"):
        embed.add_field(name="Changelog", value=truncate(release["changelog"], 1000), inline=False)

    await reply(ctx, embed, link_view(("Download the app", DOWNLOAD_URL)))

class DetailsView(OwnedView):
    @discord.ui.button(label="My points", style=discord.ButtonStyle.primary)
    async def my_points_button(self, interaction: discord.Interaction, button: discord.ui.Button):
        await send_account_followup(interaction, build_points_embed)

@bot.hybrid_command(name="details", description="Get details about points.")
async def details(ctx: commands.Context):
    await ctx.defer(ephemeral=True)

    max_points = 9
    pts_per_session = 1
    try:
        async with httpx.AsyncClient(follow_redirects=True, timeout=10.0) as client:
            max_points = to_number(await fetch_variable(client, "max_points"), 9)
            pts_per_session = to_number(await fetch_variable(client, "pts_per_sessions"), 1)
    except Exception as e:
        print(f"[details] variable lookup failed: {e}")

    embed = base_embed(
        "Points Details",
        "How points work in the association.",
        user=ctx.author,
    )
    embed.add_field(name="Maximum points", value=str(max_points), inline=True)
    embed.add_field(name="Points per session", value=str(pts_per_session), inline=True)

    await reply(ctx, embed, DetailsView(ctx.author.id))

INFO_GROUPS = [
    (
        "Association",
        [
            ("About Us", "https://hainu.fr/englishspeakers/public/about.php"),
            ("Events / Blog", "https://hainu.fr/englishspeakers/public/blog.php"),
            ("Points Leaderboard", LEADERBOARD_URL),
            ("Contact", "https://hainu.fr/englishspeakers/public/contact.php"),
        ],
    ),
    (
        "Students",
        [
            ("Student Login", STUDENT_LOGIN_URL),
            ("App Download", DOWNLOAD_URL),
            ("MyGES (School Portal)", "https://myges.fr"),
        ],
    ),
    (
        "Community and legal",
        [
            ("Discord Community", "https://discord.gg/7MWxC8azvM"),
            ("Terms of Service", TOS_URL),
            ("Privacy Policy", PRIVACY_URL),
        ],
    ),
]

@bot.hybrid_command(name="info", description="Get helpful links and portal resources.")
async def info(ctx: commands.Context):
    embed = base_embed("Useful Links and Resources", "Everything you need, in one place.")
    for group, links in INFO_GROUPS:
        embed.add_field(
            name=group,
            value="\n".join(f"[{label}]({url})" for label, url in links),
            inline=False,
        )

    view = link_view(
        ("Student portal", STUDENT_LOGIN_URL),
        ("Download the app", DOWNLOAD_URL),
        ("Leaderboard", LEADERBOARD_URL),
        ("Discord community", "https://discord.gg/7MWxC8azvM"),
    )
    await reply(ctx, embed, view, ephemeral=False)

# ---------- Help ----------

HELP_SECTIONS = {
    "account": (
        "Account",
        [
            ("/me", "All the info about your account"),
            ("/points", "Your points balance"),
            ("/history", "Your point changes and why"),
            ("/attendance", "Your attendance record"),
            ("/change_password", "Change your password"),
            ("/pdf", "Export your member report as a PDF"),
            ("/rgpd", "Data privacy and your rights (GDPR)"),
        ],
    ),
    "schedule": (
        "Schedule and sessions",
        [
            ("/sessions", "Next and latest sessions"),
            ("/events", "Upcoming association events"),
            ("/calendar", "Your personal calendar"),
            ("/open", "Submission windows open for your class"),
            ("/goals", "Your goals and progress"),
        ],
    ),
    "community": (
        "Community and resources",
        [
            ("/leaderboard", "Top speakers (opt-in only)"),
            ("/app", "Latest Android app release"),
            ("/details", "Maximum points and points per session"),
            ("/info", "Official links and portals"),
            ("/help", "This menu"),
        ],
    ),
}

HELP_TABS = [("overview", "Overview")] + [(key, value[0]) for key, value in HELP_SECTIONS.items()]

def build_help_embed(key: str) -> discord.Embed:
    if key == "overview":
        embed = base_embed(
            "Help",
            "Pick a category with the buttons below. Most replies are only visible to you.",
        )
        for section_key, (title, items) in HELP_SECTIONS.items():
            embed.add_field(name=title, value=" ".join(f"`{cmd}`" for cmd, _ in items), inline=False)
        return embed

    title, items = HELP_SECTIONS[key]
    return base_embed(title, "\n".join(f"`{cmd}`  {desc}" for cmd, desc in items))

class HelpView(OwnedView):
    def __init__(self, owner_id: int, current: str = "overview"):
        super().__init__(owner_id, timeout=300)
        self.current = current
        self.tab_buttons = {}
        for key, label in HELP_TABS:
            button = discord.ui.Button(label=label)
            button.callback = self._make_callback(key)
            self.tab_buttons[key] = button
            self.add_item(button)
        self._sync()

    def _sync(self):
        for key, button in self.tab_buttons.items():
            selected = key == self.current
            button.style = discord.ButtonStyle.primary if selected else discord.ButtonStyle.secondary
            button.disabled = selected

    def _make_callback(self, key: str):
        async def callback(interaction: discord.Interaction):
            self.current = key
            self._sync()
            await interaction.response.edit_message(embed=build_help_embed(key), view=self)
        return callback

@bot.hybrid_command(name="help", description="Display all available bot commands.")
async def help_command(ctx: commands.Context):
    await reply(ctx, build_help_embed("overview"), HelpView(ctx.author.id), ephemeral=False)

# ---------- GDPR ----------

class RgpdView(OwnedView):
    def __init__(self, owner_id: int):
        super().__init__(owner_id)
        self.add_item(discord.ui.Button(label="Privacy Policy", url=PRIVACY_URL))
        self.add_item(discord.ui.Button(label="Terms of Service", url=TOS_URL))

    @discord.ui.button(label="View my data", style=discord.ButtonStyle.primary)
    async def my_data_button(self, interaction: discord.Interaction, button: discord.ui.Button):
        await send_account_followup(interaction, build_me_embed)

@bot.hybrid_command(name="rgpd", description="Get information about your data privacy and rights under GDPR.")
async def rgpd(ctx: commands.Context):
    await ctx.defer(ephemeral=True)

    embed = base_embed(
        "Data Privacy and GDPR",
        (
            "We respect your privacy and comply with the General Data Protection Regulation (GDPR). "
            "You have the right to access, rectify, or request the deletion of your personal data."
        ),
        user=ctx.author,
    )
    embed.add_field(
        name="Account deletion",
        value=(
            "Some data is necessary for account management and cannot be deleted if it affects your account functionality. "
            "If you wish to delete your account entirely, any points, attendance, and achievements will be permanently removed."
        ),
        inline=False,
    )
    embed.add_field(
        name="See your data",
        value="Use the button below or the `/me` command to view the information we hold on you.",
        inline=False,
    )
    await reply(ctx, embed, RgpdView(ctx.author.id))

# ---------- Error Handlers (prevent "thinking..." forever) ----------

@bot.event
async def on_command_error(ctx: commands.Context, error: commands.CommandError):
    if isinstance(error, commands.CommandNotFound):
        return

    if isinstance(error, (commands.BadArgument, commands.MissingRequiredArgument)):
        try:
            await fail(ctx, "Invalid or missing argument. Use the slash command to see what each option expects.", "Invalid argument")
        except Exception:
            pass
        return

    original = getattr(error, "original", error)
    print(f"[command error] /{getattr(ctx.command, 'name', '?')}: {original!r}")

    try:
        await fail(ctx, "Something went wrong while running this command. Please try again later.")
    except Exception as send_error:
        print(f"[command error] could not notify user: {send_error!r}")

@bot.tree.error
async def on_app_command_error(interaction: discord.Interaction, error: app_commands.AppCommandError):
    original = getattr(error, "original", error)
    print(f"[app command error] {original!r}")

    embed = error_embed("Something went wrong while running this command. Please try again later.")
    try:
        if interaction.response.is_done():
            await interaction.followup.send(embed=embed, ephemeral=True)
        else:
            await interaction.response.send_message(embed=embed, ephemeral=True)
    except Exception as send_error:
        print(f"[app command error] could not notify user: {send_error!r}")

# ---------- Endpoints ----------

@app.post("/send-dm", dependencies=[Depends(require_api_key), Depends(require_bot_ready)])
async def send_dm(payload: DMPayload):
    user = await resolve_user(payload.target)
    try:
        dm_channel = user.dm_channel or await user.create_dm()
        await dm_channel.send(payload.message)
        return {"status": "success", "recipient": str(user), "message": payload.message}
    except discord.Forbidden:
        raise HTTPException(
            status_code=403,
            detail="Cannot send DM to this user. DMs closed or bot blocked.",
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/trigger-command", dependencies=[Depends(require_api_key), Depends(require_bot_ready)])
async def trigger_command(payload: ChannelPayload):
    channel = await resolve_channel(payload.channel_id)
    try:
        await channel.send(payload.message)
        return {"status": "success"}
    except discord.Forbidden:
        raise HTTPException(status_code=403, detail="Missing permission in channel.")
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/trigger-embed", dependencies=[Depends(require_api_key), Depends(require_bot_ready)])
async def trigger_embed(payload: ChannelPayload):
    channel = await resolve_channel(payload.channel_id)
    try:
        embed = discord.Embed(description=payload.message, color=discord.Color.blue())
        await channel.send(embed=embed)
        return {"status": "success"}
    except discord.Forbidden:
        raise HTTPException(
            status_code=403,
            detail="Missing permission in channel.",
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

# ---------- Bot Events ----------

@bot.event
async def setup_hook():
    if GUILD_ID:
        guild = discord.Object(id=int(GUILD_ID))
        bot.tree.copy_global_to(guild=guild)
        synced = await bot.tree.sync(guild=guild)
        print(f"Synced {len(synced)} slash command(s) to Guild ID {GUILD_ID}.")
    else:
        synced = await bot.tree.sync()
        print(f"Synced {len(synced)} global slash command(s).")

@bot.event
async def on_ready():
    print(f"Logged in as {bot.user} (ID: {bot.user.id})")

import json  # add this to your imports at the top

# ---------- /discord_ids (admins only) ----------

async def build_discord_ids_report() -> list:
    """Collects every discord_username in the DB (speakers + admins) and resolves
    each one to a Discord user ID using the members of the guilds the bot is in.
    Returns the list of {"username", "ids"?} entries followed by a summary entry."""
    speakers = await fetch_speakers()
    usernames = [s.get("discord_username") for s in speakers]

    # Admin accounts too (best effort: the list route may differ on your API)
    try:
        data = await api_request("GET", {"resource": "admins"})
        usernames += [a.get("discord_username") for a in data.get("admins", [])]
    except Exception as e:
        print(f"[discord_ids] admins list failed: {e}")

    # username (lowercase) -> Discord ID, built from every guild the bot can see
    index = {}
    for guild in bot.guilds:
        if not guild.chunked:
            try:
                await guild.chunk()
            except Exception as e:
                print(f"[discord_ids] chunk failed for guild {guild.id}: {e}")
        for member in guild.members:
            index.setdefault(member.name.lower(), member.id)

    results = []
    found = 0
    for raw in usernames:
        name = (raw or "").strip()
        entry = {"username": name or "NULL"}
        member_id = index.get(name.lstrip("@").lower()) if name else None
        if member_id:
            entry["ids"] = str(member_id)
            found += 1
        results.append(entry)

    results.append({"found": found, "notFound": len(usernames) - found})
    return results

@bot.tree.command(name="discord_ids", description="Admins only: export the Discord IDs of all usernames in the database.")
async def discord_ids(interaction: discord.Interaction):
    await interaction.response.defer(ephemeral=True, thinking=True)

    # Admin check: the caller's Discord username must be linked to an admin account
    try:
        admin = await find_admin_by_discord(interaction.user)
    except Exception as e:
        await interaction.followup.send(embed=error_embed(describe_error(e)), ephemeral=True)
        return

    if not admin:
        await interaction.followup.send(
            embed=error_embed("This command is reserved for admins.", "Not allowed"),
            ephemeral=True,
        )
        return

    try:
        report = await build_discord_ids_report()
    except Exception as e:
        await interaction.followup.send(embed=error_embed(describe_error(e)), ephemeral=True)
        return

    payload = json.dumps(report, indent=2, ensure_ascii=False).encode("utf-8")
    file = discord.File(fp=io.BytesIO(payload), filename="discord_ids.json")
    summary = report[-1]
    await interaction.followup.send(
        content=f"Found **{summary['found']}** IDs, **{summary['notFound']}** not found.",
        file=file,
        ephemeral=True,
    )

# Local execution fallback
if __name__ == "__main__":
    port = int(os.getenv("PORT", 8000))
    uvicorn.run("main:app", host="0.0.0.0", port=port, reload=False)