-- @case id=N01 class=parser expect=error feature=unclosed-function
local function broken(a, b)
  return a + b

-- @case id=N02 class=parser expect=error feature=garbage-token
local x = = 5
