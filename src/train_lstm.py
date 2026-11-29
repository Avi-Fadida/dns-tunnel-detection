"""Character-level LSTM model and training routine for DNS names."""

import string
from pathlib import Path

import pandas as pd
import torch
from torch import Tensor, nn
from torch.utils.data import DataLoader, TensorDataset

CHARACTERS = string.ascii_lowercase + string.digits + ".-"
CHARACTER_TO_INDEX = {character: index + 1 for index, character in enumerate(CHARACTERS)}
VOCAB_SIZE = len(CHARACTER_TO_INDEX) + 1


def encode_name(name: str, max_length: int = 100) -> list[int]:
    """Encode a DNS name as a fixed-length sequence of character IDs."""
    sequence = [CHARACTER_TO_INDEX.get(character, 0) for character in name.lower()[:max_length]]
    return sequence + [0] * (max_length - len(sequence))


class DnsLstm(nn.Module):
    """Bidirectional character LSTM used by the optional query-name ensemble."""

    def __init__(self, vocabulary_size: int, embedding_dim: int = 32, hidden_dim: int = 64) -> None:
        super().__init__()
        self.embedding = nn.Embedding(vocabulary_size, embedding_dim, padding_idx=0)
        self.lstm = nn.LSTM(embedding_dim, hidden_dim, batch_first=True, bidirectional=True)
        self.fc = nn.Linear(hidden_dim * 2, 1)

    def logits(self, inputs: Tensor) -> Tensor:
        _, (hidden, _) = self.lstm(self.embedding(inputs))
        return self.fc(torch.cat((hidden[-2], hidden[-1]), dim=1)).squeeze(-1)

    def forward(self, inputs: Tensor) -> Tensor:
        return self.logits(inputs).sigmoid()


def train(training_data: pd.DataFrame, output_dir: Path, seed: int = 42) -> None:
    """Fit the LSTM on labeled names and save its weights."""
    torch.manual_seed(seed)
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    dataset = TensorDataset(
        torch.tensor([encode_name(name) for name in training_data["domain"]], dtype=torch.long),
        torch.tensor(training_data["label"].to_numpy(), dtype=torch.float32),
    )
    batches = DataLoader(dataset, batch_size=64, shuffle=True)
    model = DnsLstm(VOCAB_SIZE).to(device)
    loss = nn.BCEWithLogitsLoss()
    optimizer = torch.optim.Adam(model.parameters(), lr=0.001)
    model.train()
    for _ in range(5):
        for names, labels in batches:
            optimizer.zero_grad()
            loss(model.logits(names.to(device)), labels.to(device)).backward()
            optimizer.step()
    torch.save(model.state_dict(), output_dir / "lstm_model.pth")
