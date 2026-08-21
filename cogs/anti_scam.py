
import asyncio
import logging
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone

import discord
from discord.ext import commands

from database import Database
from detector import analyze_message

logger = logging.getLogger("scam_detect.anti_scam")

_MAX_TIMEOUT_SECONDS = 2_419_200

class _SpamTracker:

    def __init__(self) -> None:
        self._history: dict[tuple[int, int], deque[datetime]] = defaultdict(deque)

    def record_and_check(
        self, guild_id: int, user_id: int, threshold: int, window_seconds: int
    ) -> bool:
        now = datetime.now(timezone.utc)
        cutoff = now - timedelta(seconds=window_seconds)
        history = self._history[(guild_id, user_id)]

        # Evict expired entries from the left end.
        while history and history[0] < cutoff:
            history.popleft()

        history.append(now)
        return len(history) >= threshold

class _ModActionView(discord.ui.View):

    def __init__(self, offender: discord.Member) -> None:
        super().__init__(timeout=900)
        self.offender = offender

    async def _check_perms(self, interaction: discord.Interaction) -> bool:
        if not interaction.user.guild_permissions.kick_members:  # type: ignore[union-attr]
            await interaction.response.send_message(
                "❌ You need **Kick Members** permission to use this.", ephemeral=True
            )
            return False
        await interaction.response.defer(ephemeral=True)
        return True

    async def _resolve_member(
        self, interaction: discord.Interaction
    ) -> discord.Member | None:
        member = interaction.guild.get_member(self.offender.id)  # type: ignore[union-attr]
        if member is None:
            await interaction.followup.send(
                "❌ Member is no longer in this server.", ephemeral=True
            )
        return member

    def _disable_buttons(self) -> None:
        for child in self.children:
            if isinstance(child, discord.ui.Button):
                child.disabled = True

    async def _finalise(self, interaction: discord.Interaction, label: str) -> None:
        self._disable_buttons()
        embed = interaction.message.embeds[0]  # type: ignore[union-attr]
        embed.set_footer(
            text=(
                f"Action: {label} by {interaction.user} — "
                f"{datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}"
            )
        )
        await interaction.message.edit(embed=embed, view=self)  # type: ignore[union-attr]

    @discord.ui.button(label="Kick", style=discord.ButtonStyle.danger, emoji="👢")
    async def kick_button(
        self, interaction: discord.Interaction, _: discord.ui.Button
    ) -> None:
        if not await self._check_perms(interaction):
            return
        member = await self._resolve_member(interaction)
        if member is None:
            return
        try:
            await member.kick(reason=f"Scam/spam — kicked by {interaction.user}")
            await self._finalise(interaction, f"Kicked by {interaction.user}")
            await interaction.followup.send(f"✅ {member.mention} has been kicked.", ephemeral=True)
        except discord.Forbidden:
            await interaction.followup.send("❌ Missing permission to kick.", ephemeral=True)

    @discord.ui.button(label="Ban", style=discord.ButtonStyle.danger, emoji="🔨")
    async def ban_button(
        self, interaction: discord.Interaction, _: discord.ui.Button
    ) -> None:
        if not await self._check_perms(interaction):
            return
        try:
            await interaction.guild.ban(  # type: ignore[union-attr]
                discord.Object(id=self.offender.id),
                reason=f"Scam/spam — banned by {interaction.user}",
                delete_message_days=1,
            )
            await self._finalise(interaction, f"Banned by {interaction.user}")
            await interaction.followup.send(
                f"✅ {self.offender.mention} has been banned.", ephemeral=True
            )
        except discord.Forbidden:
            await interaction.followup.send("❌ Missing permission to ban.", ephemeral=True)

    @discord.ui.button(label="Timeout 24 h", style=discord.ButtonStyle.secondary, emoji="⏱️")
    async def timeout_button(
        self, interaction: discord.Interaction, _: discord.ui.Button
    ) -> None:
        if not await self._check_perms(interaction):
            return
        member = await self._resolve_member(interaction)
        if member is None:
            return
        until = datetime.now(timezone.utc) + timedelta(hours=24)
        try:
            await member.timeout(until, reason=f"Scam/spam — timed out by {interaction.user}")
            await self._finalise(interaction, f"Timeout 24 h by {interaction.user}")
            await interaction.followup.send(
                f"✅ {member.mention} timed out for 24 hours.", ephemeral=True
            )
        except discord.Forbidden:
            await interaction.followup.send("❌ Missing permission to timeout.", ephemeral=True)

    @discord.ui.button(label="Dismiss", style=discord.ButtonStyle.success, emoji="✅")
    async def dismiss_button(
        self, interaction: discord.Interaction, _: discord.ui.Button
    ) -> None:
        if not await self._check_perms(interaction):
            return
        await self._finalise(interaction, f"Dismissed by {interaction.user}")
        await interaction.followup.send("Alert dismissed.", ephemeral=True)

    async def on_timeout(self) -> None:
        self._disable_buttons()


class AntiScam(commands.Cog):
    def __init__(self, bot: commands.Bot, db: Database) -> None:
        self.bot = bot
        self.db = db
        self._spam = _SpamTracker()

    async def _apply_actions(
        self,
        settings: dict,
        message: discord.Message,
        member: discord.Member,
        reason: str,
    ) -> str:
        actions: list[str] = []

        if settings["auto_delete"]:
            try:
                await message.delete()
                actions.append("message deleted")
            except discord.NotFound:
                pass  # Already gone — fine.
            except discord.Forbidden:
                logger.warning(
                    "No permission to delete message %d in guild %d",
                    message.id,
                    message.guild.id,
                )

        duration = settings["timeout_duration"]
        if duration > 0:
            clamped = min(duration, _MAX_TIMEOUT_SECONDS)
            until = datetime.now(timezone.utc) + timedelta(seconds=clamped)
            try:
                await member.timeout(until, reason=reason[:512])
                actions.append(f"timed out {clamped}s")
            except discord.Forbidden:
                logger.warning(
                    "No permission to timeout %s in guild %d", member, message.guild.id
                )

        return ", ".join(actions).capitalize() if actions else "None (auto-mod disabled)"

    async def _post_alert(
        self,
        settings: dict,
        member: discord.Member,
        message: discord.Message,
        reason: str,
        action_taken: str,
    ) -> None:
        log_channel_id: int = settings.get("log_channel_id") or 0
        if not log_channel_id:
            return

        channel = message.guild.get_channel(log_channel_id)
        if not isinstance(channel, discord.TextChannel):
            return

        reason_display = reason if len(reason) <= 1024 else reason[:1021] + "…"
        content_display = (
            f"```{message.content[:997]}```" if message.content else "*empty*"
        )

        embed = discord.Embed(
            title="🚨 Scam / Spam Alert",
            colour=discord.Colour.red(),
            timestamp=datetime.now(timezone.utc),
        )
        embed.set_author(name=str(member), icon_url=member.display_avatar.url)
        embed.add_field(name="Member", value=member.mention, inline=True)
        embed.add_field(
            name="Account age",
            value=discord.utils.format_dt(member.created_at, "R"),
            inline=True,
        )
        embed.add_field(
            name="Joined",
            value=discord.utils.format_dt(member.joined_at, "R")
            if member.joined_at
            else "Unknown",
            inline=True,
        )
        embed.add_field(name="Channel", value=message.channel.mention, inline=True)
        embed.add_field(name="Auto-action", value=action_taken, inline=True)
        embed.add_field(name="Reason", value=reason_display, inline=False)
        embed.add_field(name="Message", value=content_display, inline=False)
        embed.add_field(
            name="Jump", value=f"[context]({message.jump_url})", inline=False
        )
        embed.set_footer(text=f"User ID: {member.id}")

        try:
            await channel.send(embed=embed, view=_ModActionView(member))
        except discord.Forbidden:
            logger.warning(
                "Cannot post to log channel %d in guild %d",
                log_channel_id,
                message.guild.id,
            )

    @commands.Cog.listener()
    async def on_message(self, message: discord.Message) -> None:
        if not message.guild or message.author.bot or message.webhook_id:
            return

        member = message.guild.get_member(message.author.id)
        if member is None:
            return

        if member.guild_permissions.administrator:
            return

        guild_id = message.guild.id
        settings = await self.db.get_settings(guild_id)

        if self._spam.record_and_check(
            guild_id,
            member.id,
            settings["spam_threshold"],
            settings["spam_interval"],
        ):
            reason = (
                f"Spam: ≥{settings['spam_threshold']} messages "
                f"in {settings['spam_interval']}s"
            )
            action = await self._apply_actions(settings, message, member, reason)
            await asyncio.gather(
                self.db.log_incident(
                    guild_id, member.id, str(member), message.content[:2000], reason, action
                ),
                self._post_alert(settings, member, message, reason, action),
            )
            return

        blocked_domains, blocked_keywords, allowed_domains = await asyncio.gather(
            self.db.get_blocklist_domains(guild_id),
            self.db.get_blocklist_keywords(guild_id),
            self.db.get_allowlist_domains(guild_id),
        )

        flagged, reason = analyze_message(
            message.content,
            blocked_domains=blocked_domains,
            blocked_keywords=blocked_keywords,
            allowed_domains=allowed_domains,
        )

        if not flagged:
            return

        action = await self._apply_actions(settings, message, member, reason)
        await asyncio.gather(
            self.db.log_incident(
                guild_id, member.id, str(member), message.content[:2000], reason, action
            ),
            self._post_alert(settings, member, message, reason, action),
        )


async def setup(bot: commands.Bot) -> None:
    db: Database | None = getattr(bot, "db", None)
    if db is None:
        raise RuntimeError(
            "AntiScam cog requires bot.db to be initialised. "
            "Call Database.init() before loading this cog."
        )
    await bot.add_cog(AntiScam(bot, db))
