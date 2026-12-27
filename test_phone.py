from app import phone_cards
def e164(q): return phone_cards(q)[0]["data"]["e164"]
def links(q): return [c.get("url") for c in phone_cards(q)]
assert e164("+919876543210")=="+919876543210"
assert "https://wa.me/919876543210" in links("+919876543210")
assert e164("+14155552671")=="+14155552671"
assert e164("01712345678")=="+8801712345678"
assert e164("+8801712345678")=="+8801712345678"
assert phone_cards("+919876543210")[0]["data"]["country"]=="India"
print("phone tests ok")
