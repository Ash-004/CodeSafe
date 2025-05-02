def func_a():
    print("A")
    func_b()

def func_b():
    print("B")

class MyClass:
    def method_x(self):
        print("X")
        self.method_y()
        func_a() # Call global function

    def method_y(self):
        print("Y")

if __name__ == "__main__":
    func_a()
    m = MyClass()
    m.method_x()
    # Call external/unresolved function
    unresolved_call() 