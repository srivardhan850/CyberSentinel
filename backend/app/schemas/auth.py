from typing import Literal
from pydantic import BaseModel, Field
Role = Literal["administrator", "soc_analyst", "viewer"]

class Login(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)



class UserCreate(BaseModel):
    username: str = Field(min_length=3, max_length=64, pattern=r"^[a-zA-Z0-9_.-]+$")
    password: str = Field(min_length=12, max_length=128)
    role: Role



class UserUpdate(BaseModel):
    role: Role
    active: bool
