"""Small TF-IDF retriever so the RAG part runs offline with no embedding service."""
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity


class Retriever:
    def __init__(self, docs: dict[str, str]):
        self.names = list(docs)
        self.texts = list(docs.values())
        self.vec = TfidfVectorizer(stop_words="english")
        self.matrix = self.vec.fit_transform(self.texts)

    def search(self, query: str, k: int = 2) -> list[tuple[str, str]]:
        scores = cosine_similarity(self.vec.transform([query]), self.matrix)[0]
        top = scores.argsort()[::-1][:k]
        return [(self.names[i], self.texts[i]) for i in top if scores[i] > 0]
