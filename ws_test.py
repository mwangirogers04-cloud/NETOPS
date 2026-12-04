import asyncio
import os
import websockets

WS_URL = os.environ.get("NETOPS_WS_URL", "ws://localhost:8000/ws/events")


async def listen_for_events():
    async with websockets.connect(WS_URL) as websocket:

        print(f"Connected to NETOPS WebSocket ({WS_URL})")
        print("Waiting for events...")

        while True:
            message = await websocket.recv()
            print("")
            print("EVENT RECEIVED:")
            print(message)


if __name__ == "__main__":
    asyncio.run(listen_for_events())

