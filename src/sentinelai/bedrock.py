"""Optional AWS Bedrock Converse adapter. Install boto3 separately via project extras."""

import os


class BedrockAdapter:
    def __init__(self, model_id: str | None = None, region: str | None = None):
        try:
            import boto3
        except ImportError as exc:
            raise RuntimeError("Install boto3 to use the Bedrock adapter") from exc
        self.model_id = model_id or os.getenv("BEDROCK_MODEL_ID")
        if not self.model_id:
            raise ValueError("BEDROCK_MODEL_ID is required")
        self.client = boto3.client(
            "bedrock-runtime", region_name=region or os.getenv("AWS_REGION", "ap-south-1")
        )

    def converse(self, system_prompt: str, user_text: str) -> dict:
        return self.client.converse(
            modelId=self.model_id,
            system=[{"text": system_prompt}],
            messages=[{"role": "user", "content": [{"text": user_text}]}],
            inferenceConfig={"maxTokens": 800, "temperature": 0.1},
        )
