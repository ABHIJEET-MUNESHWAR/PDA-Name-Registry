import express, { Request, Response } from "express";
import { PublicKey } from "@solana/web3.js";
import bs58 from "bs58";
import nacl from "tweetnacl";

const app = express();
app.use(express.json());

// --- Types & Storage ---

interface Registration {
    id: number;
    name: string;
    programId: string;
    pda: string;
    owner: string;
    bump: number;
    createdAt: string;
    parentName: string | null;
    parentPda: string | null;
}

let registrations: Registration[] = [];
let nextId = 1;

// --- Helper: Validate Solana Address ---
const isValidKey = (key: string) => {
    try {
        new PublicKey(key);
        return true;
    } catch {
        return false;
    }
};

// --- Registration ---

app.post("/api/registry/register", (req: Request, res: Response) => {
    const { name, programId, owner } = req.body;

    if (!name || !programId || !owner) return res.status(400).json({ error: "Missing fields" });
    if (!isValidKey(programId) || !isValidKey(owner)) return res.status(400).json({ error: "Invalid keys" });

    const existing = registrations.find(r => r.name === name && r.programId === programId && !r.parentPda);
    if (existing) return res.status(409).json({ error: "Name already registered" });

    try {
        const progKey = new PublicKey(programId);
        const [pda, bump] = PublicKey.findProgramAddressSync(
            [Buffer.from("name"), Buffer.from(name)],
            progKey
        );

        const entry: Registration = {
            id: nextId++,
            name,
            programId,
            pda: pda.toBase58(),
            owner,
            bump,
            createdAt: new Date().toISOString(),
            parentName: null,
            parentPda: null
        };

        registrations.push(entry);
        res.status(201).json(entry);
    } catch (e) {
        res.status(400).json({ error: "Derivation failed" });
    }
});

// --- Resolve ---

app.get("/api/registry/resolve/:programId/:name", (req: Request, res: Response) => {
    const { programId, name } = req.params;
    const entry = registrations.find(r => r.programId === programId && r.name === name && !r.parentPda);

    if (!entry) return res.status(404).json({ error: "Name not found" });
    res.json(entry);
});

// --- Sub-names ---

app.post("/api/registry/sub/register", (req: Request, res: Response) => {
    const { parentName, subName, programId, owner } = req.body;

    if (!parentName || !subName || !programId || !owner) return res.status(400).json({ error: "Missing fields" });

    const parent = registrations.find(r => r.name === parentName && r.programId === programId && !r.parentPda);
    if (!parent) return res.status(404).json({ error: "Parent name not found" });

    const existingSub = registrations.find(r => r.name === subName && r.parentPda === parent.pda);
    if (existingSub) return res.status(409).json({ error: "Sub-name already exists under this parent" });

    try {
        const progKey = new PublicKey(programId);
        const parentPdaKey = new PublicKey(parent.pda);
        const [pda, bump] = PublicKey.findProgramAddressSync(
            [Buffer.from("sub"), parentPdaKey.toBuffer(), Buffer.from(subName)],
            progKey
        );

        const entry: Registration = {
            id: nextId++,
            name: subName,
            parentName,
            parentPda: parent.pda,
            programId,
            pda: pda.toBase58(),
            owner,
            bump,
            createdAt: new Date().toISOString()
        };

        registrations.push(entry);
        res.status(201).json(entry);
    } catch (e) {
        res.status(400).json({ error: "Invalid inputs" });
    }
});

app.get("/api/registry/sub/resolve/:programId/:parentName/:subName", (req: Request, res: Response) => {
    const { programId, parentName, subName } = req.params;
    const parent = registrations.find(r => r.name === parentName && r.programId === programId && !r.parentPda);

    if (!parent) return res.status(404).json({ error: "Parent not found" });

    const sub = registrations.find(r => r.name === subName && r.parentPda === parent.pda);
    if (!sub) return res.status(404).json({ error: "Sub-name not found" });

    res.json(sub);
});

// --- Transfer Ownership ---

app.post("/api/registry/transfer", (req: Request, res: Response) => {
    const { programId, name, newOwner, signature, message } = req.body;

    if (!programId || !name || !newOwner || !signature || !message) {
        return res.status(400).json({ error: "Missing fields" });
    }

    const expectedMessage = `transfer:${name}:to:${newOwner}`;
    if (message !== expectedMessage) {
        return res.status(400).json({ error: "Message format mismatch" });
    }

    const entry = registrations.find(r => r.programId === programId && r.name === name);
    if (!entry) return res.status(404).json({ error: "Name not found" });

    try {
        const currentOwnerPubKey = bs58.decode(entry.owner);
        const sigBytes = bs58.decode(signature);
        const msgBytes = Buffer.from(message, "utf8");

        const isValid = nacl.sign.detached.verify(msgBytes, sigBytes, currentOwnerPubKey);

        if (!isValid) {
            return res.status(403).json({ error: "Invalid signature" });
        }

        entry.owner = newOwner;
        res.json(entry);
    } catch (e) {
        res.status(400).json({ error: "Invalid cryptographic inputs" });
    }
});

// --- Verify PDA ---

app.post("/api/registry/verify", (req: Request, res: Response) => {
    const { address, programId, seeds } = req.body;

    if (!address || !programId || !Array.isArray(seeds)) {
        return res.status(400).json({ error: "Missing fields" });
    }

    try {
        const progKey = new PublicKey(programId);
        const seedBuffers = seeds.map(s => Buffer.from(s, "utf8"));
        const [expectedPda, bump] = PublicKey.findProgramAddressSync(seedBuffers, progKey);

        res.json({
            valid: expectedPda.toBase58() === address,
            expectedPda: expectedPda.toBase58(),
            bump
        });
    } catch (e) {
        res.status(400).json({ error: "Invalid programId or derivation error" });
    }
});

// --- List ---

app.get("/api/registry/list/:programId", (req: Request, res: Response) => {
    const { programId } = req.params;
    const { owner } = req.query;

    let list = registrations.filter(r => r.programId === programId && r.parentPda === null);
    if (owner) {
        list = list.filter(r => r.owner === owner);
    }

    res.json(list);
});

app.get("/api/registry/list/:programId/:name/subs", (req: Request, res: Response) => {
    const { programId, name } = req.params;

    const parent = registrations.find(r => r.name === name && r.programId === programId && !r.parentPda);
    if (!parent) return res.status(404).json({ error: "Parent name not found" });

    const subs = registrations.filter(r => r.parentPda === parent.pda);
    res.json(subs);
});

app.listen(3000, () => {
    console.log("Registry Server running on port 3000");
});