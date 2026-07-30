import tensorflow as tf


def build_model(input_shape=(256,256,1)):

    model = tf.keras.Sequential([

        tf.keras.layers.Conv2D(

            32,

            (3,3),

            activation="relu",

            input_shape=input_shape

        ),

        tf.keras.layers.BatchNormalization(),

        tf.keras.layers.MaxPooling2D(),


        tf.keras.layers.Conv2D(

            64,

            (3,3),

            activation="relu"

        ),

        tf.keras.layers.BatchNormalization(),

        tf.keras.layers.MaxPooling2D(),


        tf.keras.layers.Conv2D(

            128,

            (3,3),

            activation="relu"

        ),

        tf.keras.layers.MaxPooling2D(),


        tf.keras.layers.Flatten(),


        tf.keras.layers.Dense(

            256,

            activation="relu"

        ),

        tf.keras.layers.Dropout(0.4),


        tf.keras.layers.Dense(

            1,

            activation="sigmoid"

        )

    ])


    model.compile(

        optimizer="adam",

        loss="binary_crossentropy",

        metrics=["accuracy"]

    )


    return model