from sqlalchemy import ForeignKey,String
from sqlalchemy.orm import Mapped,mapped_column
from ..database import Base


class AdditionalTechnique(Base):
    __tablename__="additional_techniques"
    finding_id: Mapped[int]=mapped_column(ForeignKey("findings.id"),primary_key=True)
    technique_id: Mapped[str]=mapped_column(String(32),primary_key=True)
    name: Mapped[str | None]=mapped_column(String(180),nullable=True)
