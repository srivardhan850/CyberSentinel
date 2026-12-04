from fastapi import UploadFile, HTTPException

async def read_limited(file: UploadFile, maximum: int, error: str) -> bytes:
    """Read uploads in chunks so an oversized request is not retained in memory."""
    chunks, total = [], 0
    while chunk := await file.read(64 * 1024):
        total += len(chunk)
        if total > maximum:
            raise HTTPException(413, error)
        chunks.append(chunk)
    return b"".join(chunks)
