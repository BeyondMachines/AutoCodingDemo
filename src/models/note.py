from . import db
from sqlalchemy.orm import relationship


class Note(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    content = db.Column(db.Text, nullable=False)

    user = relationship("User", back_populates="notes")

    def __repr__(self):
        return f'<Note {self.content}>'