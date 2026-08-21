import os
import sys
import logging
import discord
from discord.ext import commands
from dotenv import load_dotenv

from database import Database

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[
        logging.StreamHandler(sys.stdout),
        logging.FileHandler("bot.log", encoding="utf-8")
    ]
)
logger = logging.getLogger("scam_detect.main")

load_dotenv()
TOKEN = os.getenv("DISCORD_TOKEN")

if not TOKEN:
    logger.critical("Error: DISCORD_TOKEN is missing from the environment. Please set it in the .env file.")
    sys.exit(1)


class ScamDetectBot(commands.Bot):
    def __init__(self):
        intents = discord.Intents.default()
        intents.message_content = True
        intents.members = True
        
        super().__init__(
            command_prefix="scam!",
            intents=intents,
            help_command=None
        )
        self.db = None

    async def setup_hook(self):
        self.db = Database()
        
        logger.info("Loading cogs...")
        await self.load_extension("cogs.anti_scam")
        await self.load_extension("cogs.settings")
        logger.info("Cogs loaded successfully.")

        try:
            logger.info("Syncing global slash commands...")
            synced = await self.tree.sync()
            logger.info(f"Successfully synced {len(synced)} command(s) globally.")
        except Exception as e:
            logger.error(f"Failed to sync slash commands: {e}")

    async def on_ready(self):
        logger.info("--------------------------------------------------")
        logger.info(f"Bot connected successfully as {self.user} (ID: {self.user.id})")
        logger.info(f"Active in {len(self.guilds)} server(s).")
        logger.info("--------------------------------------------------")
        
        await self.change_presence(
            activity=discord.Activity(
                type=discord.ActivityType.watching, 
                name="for suspicious messages | /setup"
            )
        )

def main():
    bot = ScamDetectBot()
    try:
        bot.run(TOKEN)
    except discord.LoginFailure:
        logger.critical("Failed to log in: The Discord token provided is invalid.")
    except Exception as e:
        logger.critical(f"Bot execution stopped due to unhandled exception: {e}")

if __name__ == "__main__":
    main()
