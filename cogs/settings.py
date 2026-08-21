
import logging
from datetime import datetime, timezone

import discord
from discord import app_commands
from discord.ext import commands

from database import Database

logger = logging.getLogger("scam_detect.settings")

_LIST_PAGE_LIMIT = 1800


def _paginate(items: list[str], header: str) -> list[str]:
    """
    Split *items* into pages that each fit inside *_LIST_PAGE_LIMIT* chars.
    Returns a list of message strings ready to send.
    """
    pages: list[str] = []
    current_lines: list[str] = [header]
    current_len = len(header) + 1

    for item in items:
        line = f"- `{item}`"
        if current_len + len(line) + 1 > _LIST_PAGE_LIMIT:
            pages.append("\n".join(current_lines))
            current_lines = [header + " (continued)"]
            current_len = len(current_lines[0]) + 1
        current_lines.append(line)
        current_len += len(line) + 1

    if current_lines:
        pages.append("\n".join(current_lines))

    return pages


class Settings(commands.Cog):
    def __init__(self, bot: commands.Bot, db: Database) -> None:
        self.bot = bot
        self.db = db

    def _settings_embed(self, guild: discord.Guild, settings: dict) -> discord.Embed:
        embed = discord.Embed(
            title=f"⚙️ Settings — {guild.name}",
            colour=discord.Colour.blue(),
            timestamp=datetime.now(timezone.utc),
        )

        log_ch: str
        if settings["log_channel_id"]:
            ch = guild.get_channel(settings["log_channel_id"])
            log_ch = ch.mention if ch else f"⚠️ Deleted channel (ID {settings['log_channel_id']})"
        else:
            log_ch = "Not set — alerts are disabled"

        timeout_str = (
            "Disabled"
            if settings["timeout_duration"] == 0
            else f"{settings['timeout_duration']}s"
        )

        embed.add_field(name="Log Channel", value=log_ch, inline=False)
        embed.add_field(name="Auto-Delete", value="✅ Enabled" if settings["auto_delete"] else "❌ Disabled", inline=True)
        embed.add_field(name="Auto-Timeout", value=timeout_str, inline=True)
        embed.add_field(name="Spam Threshold", value=f"{settings['spam_threshold']} msgs", inline=True)
        embed.add_field(name="Spam Window", value=f"{settings['spam_interval']}s", inline=True)
        return embed
    @app_commands.command(name="setup", description="Set the channel where moderation alerts are posted.")
    @app_commands.describe(channel="Channel for alert embeds.")
    @app_commands.checks.has_permissions(manage_guild=True)
    async def setup_command(
        self, interaction: discord.Interaction, channel: discord.TextChannel
    ) -> None:
        await interaction.response.defer(ephemeral=True)

        me = interaction.guild.me
        perms = channel.permissions_for(me)
        if not perms.send_messages or not perms.embed_links:
            await interaction.followup.send(
                f"❌ I need **Send Messages** and **Embed Links** in {channel.mention}."
            )
            return

        await self.db.update_setting(interaction.guild_id, "log_channel_id", channel.id)
        await interaction.followup.send(f"✅ Alert channel set to {channel.mention}.")
    settings_group = app_commands.Group(name="settings", description="View or change bot settings.")

    @settings_group.command(name="view", description="Show current bot configuration.")
    @app_commands.checks.has_permissions(manage_guild=True)
    async def settings_view(self, interaction: discord.Interaction) -> None:
        await interaction.response.defer(ephemeral=True)
        settings = await self.db.get_settings(interaction.guild_id)
        embed = self._settings_embed(interaction.guild, settings)
        await interaction.followup.send(embed=embed)

    @settings_group.command(name="set", description="Update a bot configuration setting.")
    @app_commands.describe(key="Setting to change.", value="New value.")
    @app_commands.choices(key=[
        app_commands.Choice(name="Auto-Delete flagged messages (true/false)", value="auto_delete"),
        app_commands.Choice(name="Auto-Timeout duration in seconds (0 = disabled)", value="timeout_duration"),
        app_commands.Choice(name="Spam threshold — max messages before flagging", value="spam_threshold"),
        app_commands.Choice(name="Spam window in seconds", value="spam_interval"),
    ])
    @app_commands.checks.has_permissions(manage_guild=True)
    async def settings_set(
        self,
        interaction: discord.Interaction,
        key: app_commands.Choice[str],
        value: str,
    ) -> None:
        await interaction.response.defer(ephemeral=True)
        guild_id = interaction.guild_id
        setting_key = key.value

        try:
            if setting_key == "auto_delete":
                parsed: int | bool = value.lower() in ("true", "1", "yes", "on", "enable")
                await self.db.update_setting(guild_id, setting_key, 1 if parsed else 0)
                await interaction.followup.send(
                    f"✅ `{setting_key}` → `{'enabled' if parsed else 'disabled'}`"
                )
            else:
                parsed = int(value)
                if parsed < 0:
                    await interaction.followup.send("❌ Value must be a non-negative integer.")
                    return
                await self.db.update_setting(guild_id, setting_key, parsed)
                await interaction.followup.send(f"✅ `{setting_key}` → `{parsed}`")
        except ValueError:
            await interaction.followup.send(
                f"❌ `{value!r}` is not a valid value for `{setting_key}`."
            )


    blocklist_group = app_commands.Group(
        name="blocklist", description="Manage blocked domains and keywords."
    )

    @blocklist_group.command(name="add_domain", description="Block a domain (e.g. scam-site.ru).")
    @app_commands.describe(domain="Domain to block.")
    @app_commands.checks.has_permissions(manage_guild=True)
    async def blocklist_add_domain(
        self, interaction: discord.Interaction, domain: str
    ) -> None:
        await interaction.response.defer(ephemeral=True)
        clean = domain.lower().strip()
        if await self.db.add_blocklist_domain(interaction.guild_id, domain):
            await interaction.followup.send(f"✅ `{clean}` added to domain blocklist.")
        else:
            await interaction.followup.send(f"⚠️ `{clean}` is already blocklisted.")

    @blocklist_group.command(name="remove_domain", description="Remove a blocked domain.")
    @app_commands.describe(domain="Domain to unblock.")
    @app_commands.checks.has_permissions(manage_guild=True)
    async def blocklist_remove_domain(
        self, interaction: discord.Interaction, domain: str
    ) -> None:
        await interaction.response.defer(ephemeral=True)
        clean = domain.lower().strip()
        if await self.db.remove_blocklist_domain(interaction.guild_id, domain):
            await interaction.followup.send(f"✅ `{clean}` removed from domain blocklist.")
        else:
            await interaction.followup.send(f"❌ `{clean}` not found in domain blocklist.")

    @blocklist_group.command(name="list_domains", description="List all blocked domains.")
    @app_commands.checks.has_permissions(manage_guild=True)
    async def blocklist_list_domains(self, interaction: discord.Interaction) -> None:
        await interaction.response.defer(ephemeral=True)
        domains = await self.db.get_blocklist_domains(interaction.guild_id)
        if not domains:
            await interaction.followup.send("Domain blocklist is empty.")
            return
        for page in _paginate(domains, "📋 **Blocked Domains**"):
            await interaction.followup.send(page)

    @blocklist_group.command(name="add_keyword", description="Block a keyword or phrase.")
    @app_commands.describe(keyword="Phrase to block.")
    @app_commands.checks.has_permissions(manage_guild=True)
    async def blocklist_add_keyword(
        self, interaction: discord.Interaction, keyword: str
    ) -> None:
        await interaction.response.defer(ephemeral=True)
        clean = keyword.lower().strip()
        if await self.db.add_blocklist_keyword(interaction.guild_id, keyword):
            await interaction.followup.send(f"✅ `{clean}` added to keyword blocklist.")
        else:
            await interaction.followup.send(f"⚠️ `{clean}` is already blocklisted.")

    @blocklist_group.command(name="remove_keyword", description="Remove a blocked keyword.")
    @app_commands.describe(keyword="Phrase to unblock.")
    @app_commands.checks.has_permissions(manage_guild=True)
    async def blocklist_remove_keyword(
        self, interaction: discord.Interaction, keyword: str
    ) -> None:
        await interaction.response.defer(ephemeral=True)
        clean = keyword.lower().strip()
        if await self.db.remove_blocklist_keyword(interaction.guild_id, keyword):
            await interaction.followup.send(f"✅ `{clean}` removed from keyword blocklist.")
        else:
            await interaction.followup.send(f"❌ `{clean}` not found in keyword blocklist.")

    @blocklist_group.command(name="list_keywords", description="List all blocked keywords.")
    @app_commands.checks.has_permissions(manage_guild=True)
    async def blocklist_list_keywords(self, interaction: discord.Interaction) -> None:
        await interaction.response.defer(ephemeral=True)
        keywords = await self.db.get_blocklist_keywords(interaction.guild_id)
        if not keywords:
            await interaction.followup.send("Keyword blocklist is empty.")
            return
        for page in _paginate(keywords, "📋 **Blocked Keywords**"):
            await interaction.followup.send(page)

    allowlist_group = app_commands.Group(
        name="allowlist", description="Manage domains that bypass brand-similarity checks."
    )

    @allowlist_group.command(name="add", description="Allow a domain (bypasses typosquat checks).")
    @app_commands.describe(domain="Domain to allow.")
    @app_commands.checks.has_permissions(manage_guild=True)
    async def allowlist_add(self, interaction: discord.Interaction, domain: str) -> None:
        await interaction.response.defer(ephemeral=True)
        clean = domain.lower().strip()
        if await self.db.add_allowlist_domain(interaction.guild_id, domain):
            await interaction.followup.send(f"✅ `{clean}` added to allowlist.")
        else:
            await interaction.followup.send(f"⚠️ `{clean}` is already allowlisted.")

    @allowlist_group.command(name="remove", description="Remove an allowed domain.")
    @app_commands.describe(domain="Domain to remove.")
    @app_commands.checks.has_permissions(manage_guild=True)
    async def allowlist_remove(self, interaction: discord.Interaction, domain: str) -> None:
        await interaction.response.defer(ephemeral=True)
        clean = domain.lower().strip()
        if await self.db.remove_allowlist_domain(interaction.guild_id, domain):
            await interaction.followup.send(f"✅ `{clean}` removed from allowlist.")
        else:
            await interaction.followup.send(f"❌ `{clean}` not found in allowlist.")

    @allowlist_group.command(name="list", description="List all allowed domains.")
    @app_commands.checks.has_permissions(manage_guild=True)
    async def allowlist_list(self, interaction: discord.Interaction) -> None:
        await interaction.response.defer(ephemeral=True)
        domains = await self.db.get_allowlist_domains(interaction.guild_id)
        if not domains:
            await interaction.followup.send("Allowlist is empty.")
            return
        for page in _paginate(domains, "📋 **Allowed Domains**"):
            await interaction.followup.send(page)


    @app_commands.command(name="stats", description="Show moderation statistics for this server.")
    @app_commands.checks.has_permissions(manage_guild=True)
    async def stats_command(self, interaction: discord.Interaction) -> None:
        await interaction.response.defer(ephemeral=True)
        stats = await self.db.get_incident_stats(interaction.guild_id)

        embed = discord.Embed(
            title=f"📊 Statistics — {interaction.guild.name}",
            colour=discord.Colour.purple(),
            timestamp=datetime.now(timezone.utc),
        )
        embed.add_field(name="Total flagged", value=str(stats["total"]), inline=False)

        if stats["by_reason"]:
            lines = [
                f"- **{r[:80]}{'…' if len(r) > 80 else ''}**: {c}"
                for r, c in stats["by_reason"].items()
            ]
            reasons_str = "\n".join(lines)
            if len(reasons_str) > 1024:
                reasons_str = reasons_str[:1021] + "…"
        else:
            reasons_str = "No incidents recorded."
        embed.add_field(name="By reason", value=reasons_str, inline=False)

        if stats["top_offenders"]:
            offenders_str = "\n".join(
                f"{i + 1}. **{o['user']}** — {o['count']} flags"
                for i, o in enumerate(stats["top_offenders"])
            )
        else:
            offenders_str = "No offenders recorded."
        embed.add_field(name="Top offenders", value=offenders_str, inline=False)

        await interaction.followup.send(embed=embed)

    async def cog_app_command_error(
        self, interaction: discord.Interaction, error: app_commands.AppCommandError
    ) -> None:
        """
        Single error handler for all commands in this cog.

        Uses cog_app_command_error (discord.py 2.x) instead of attaching
        .error decorators to every command — covers all commands automatically
        and never double-responds because it checks is_done().
        """
        if isinstance(error, app_commands.MissingPermissions):
            msg = "❌ You need **Manage Server** permission to use this command."
        elif isinstance(error, app_commands.CommandOnCooldown):
            msg = f"⏳ Slow down — try again in {error.retry_after:.1f}s."
        else:
            logger.error("App command error in Settings cog: %s", error, exc_info=True)
            msg = f"❌ An unexpected error occurred: {error}"

        if interaction.response.is_done():
            await interaction.followup.send(msg, ephemeral=True)
        else:
            await interaction.response.send_message(msg, ephemeral=True)


async def setup(bot: commands.Bot) -> None:
    db: Database | None = getattr(bot, "db", None)
    if db is None:
        raise RuntimeError(
            "Settings cog requires bot.db to be initialised. "
            "Call Database.init() before loading this cog."
        )
    await bot.add_cog(Settings(bot, db))
