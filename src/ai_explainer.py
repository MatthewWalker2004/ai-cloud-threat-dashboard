import json
import os

from dotenv import load_dotenv
from openai import OpenAI


load_dotenv()


client = OpenAI(
    base_url="https://openrouter.ai/api/v1",
    api_key=os.getenv("OPENROUTER_API_KEY"),
)


def generate_ai_explanation(alert: dict) -> str:
    """
    Sends a security alert to OpenRouter and returns an AI-generated explanation.
    """

    if not os.getenv("OPENROUTER_API_KEY"):
        return (
            "OpenRouter API key not found. Add OPENROUTER_API_KEY to your .env file."
        )

    model = os.getenv("OPENROUTER_MODEL", "openai/gpt-4o-mini")

    prompt = f"""
You are a cloud security analyst reviewing an AWS security alert.

Explain the alert in a clear, professional, beginner-friendly way.

Your response must include:
1. What happened
2. Why it is risky
3. Possible attack scenario
4. Recommended remediation steps

Keep the explanation concise but useful.

Security alert:
{json.dumps(alert, indent=2)}
"""

    try:
        response = client.chat.completions.create(
            model=model,
            messages=[
                {
                    "role": "system",
                    "content": "You are a helpful cloud security analyst.",
                },
                {
                    "role": "user",
                    "content": prompt,
                },
            ],
            temperature=0.2,
            max_tokens=500,
        )

        return response.choices[0].message.content

    except Exception as error:
        return f"Failed to generate AI explanation: {error}"