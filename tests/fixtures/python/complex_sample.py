import os
import sys

def global_func_1(x):
    print(f"Global 1: {x}")
    if x > 10:
        # Call another global function
        global_func_2(x - 1)
    return x * 2

def global_func_2(y):
    # Call a standard library function (unresolved)
    print(f"Global 2: {y}")
    z = os.path.join("a", "b") 

class OuterClass:
    def __init__(self, value):
        self.value = value
        # Call own method
        self._private_method()

    def process(self, factor):
        print(f"Outer processing: {self.value} with {factor}")
        # Call global function
        result1 = global_func_1(self.value)
        # Call method of inner class
        inner = self.InnerClass(result1)
        result2 = inner.calculate(factor)
        # Call standard library
        print(f"Final result: {result2}")
        return result2

    def _private_method(self):
        print("Outer private method")

    class InnerClass:
        def __init__(self, initial):
            self.state = initial
            # Call global
            global_func_2(initial)

        def calculate(self, multiplier):
            # Call outer class method (tricky to resolve statically, might appear unresolved)
            # self._private_method() # Example of harder call to resolve
            print(f"Inner calculating: {self.state} * {multiplier}")
            # Call library
            intermediate = pow(self.state, 2)
            return intermediate * multiplier

def main_entry():
    instance = OuterClass(5)
    res = instance.process(3)
    global_func_1(20)

if __name__ == "__main__":
    main_entry() 