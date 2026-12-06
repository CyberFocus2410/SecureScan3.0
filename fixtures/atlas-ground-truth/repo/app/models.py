"""SQLAlchemy user model for ground-truth Atlas fixture."""


class Base:
    pass


def Column(*args, **kwargs):
    return None


class UserModel(Base):
    __tablename__ = "users"

    id = Column("id", primary_key=True)
    email = Column("email", nullable=False)
    phone_number = Column("phone_number", nullable=True)
