import asyncio

import logging

import os

import signal

import sys


import discord

from discord.ext import commands

from dotenv import load_dotenv


from database import Database


load_dotenv()


def setup_logging() -> None:

    log_level = os.getenv("LOG_LEVEL", "INFO").upper()

    logging.basicConfig(

        level=getattr(logging, log_level, logging.INFO),

        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",

        datefmt="%Y-%m-%d %H:%M:%S",

        handlers=[

            logging.StreamHandler(sys.stdout),

        ],

    )


    if log_level != "DEBUG":

        logging.getLogger("discord.gateway").setLevel(logging.WARNING)

        logging.getLogger("discord.http").setLevel(logging.WARNING)


logger = logging.getLogger("scam_detect.main")


COGS = [

    "cogs.settings",

    "cogs.anti_scam",

]


class ScamDetectBot(commands.Bot):

    def __init__(self, db: Database) -> None:

        intents = discord.Intents.default()

        intents.message_content = True

        intents.members = True


        super().__init__(

            command_prefix=commands.when_mentioned,

            intents=intents,

            help_command=None,

        )

        self.db = db

        self._ready = asyncio.Event()


    async def setup_hook(self) -> None:

        for cog in COGS:

            try:

                await self.load_extension(cog)

                logger.info("Loaded cog: %s", cog)

            except Exception as exc:

                logger.error("Failed to load cog %s: %s", cog, exc, exc_info=True)


        if os.getenv("SYNC_COMMANDS", "0") == "1":

            synced = await self.tree.sync()

            logger.info("Application commands synced (%d commands).", len(synced))

        else:

            logger.info(

                "Skipping command sync (set SYNC_COMMANDS=1 to force a sync on next start)."

            )


    async def on_ready(self) -> None:


        if self._ready.is_set():

            logger.info("Reconnected as %s.", self.user)

            return


        self._ready.set()

        logger.info("Ready — logged in as %s (ID: %d).", self.user, self.user.id)

        await self.change_presence(

            activity=discord.Activity(

                type=discord.ActivityType.watching,

                name="for scams",

            )

        )


    async def on_error(self, event: str, *args, **kwargs) -> None:

        logger.exception("Unhandled exception in event '%s'", event)


async def main() -> None:

    setup_logging()


    token = os.getenv("DISCORD_TOKEN")

    if not token:

        logger.critical("DISCORD_TOKEN is not set. Exiting.")

        sys.exit(1)


    db = Database(os.getenv("DB_PATH", "bot_data.db"))

    await db.init()


    bot = ScamDetectBot(db)


    loop = asyncio.get_running_loop()


    def _handle_signal() -> None:

        logger.info("Shutdown signal received, closing bot…")

        loop.create_task(bot.close())


    for sig in (signal.SIGINT, signal.SIGTERM):

        loop.add_signal_handler(sig, _handle_signal)


    try:

        async with bot:

            await bot.start(token)

    except discord.LoginFailure:

        logger.critical("Invalid DISCORD_TOKEN. Exiting.")

        sys.exit(1)

    except Exception:

        logger.exception("Fatal error, bot is shutting down.")

        sys.exit(1)

    finally:

        await db.close()

        logger.info("Database connection closed. Goodbye.")


if __name__ == "__main__":

    asyncio.run(main())
